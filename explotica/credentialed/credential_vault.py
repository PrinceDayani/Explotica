"""Credential vault — multi-credential management with priority + rotation.

Phase 58. Replaces the flat per-service {"user", "password"} dict pattern
the codebase was using before. Reality: a real scan often has multiple
credential sets ("the local-admin cred for site A, the domain-admin cred
for site B, the service account, the rotating backup cred") and the
scanner needs to TRY each in priority order, promoting/demoting based on
success per host.

Design:
  - CredentialSet: one (user, password, key) tuple with metadata
    (label, priority, last_success_ts, success_count, fail_count)
  - CredentialVault: per-service list of CredentialSets sorted by
    effective priority. try_credentials() iterates them and records
    success/failure to update priority.
  - VaultProfile: top-level container — one vault per service category
    (ssh / winrm / smb / snmp / mysql / postgres / mssql / mongodb / ...)
  - Persistence: load_profile()/save_profile() to/from JSON (user can
    edit ~/.config/explotica/credentials.json directly).

Security notes:
  - Windows: the file is encrypted with DPAPI (CryptProtectData), bound to
    the current user's login — another account, or a copied file on another
    machine, can't decrypt it. (chmod is a no-op on Windows; this is the
    real protection there.)
  - POSIX: plaintext JSON created owner-only (0600) via an atomic write.
    For ephemeral use point $EXPLOTICA_CRED_FILE at a tmpfs path.
  - Legacy plaintext files still load; saving upgrades them.
  - Secrets never appear in repr() and redacted() masks every secret-looking
    field (password, tokens, communities, passphrases, keys).
"""

from __future__ import annotations

import json
import logging
import os
import stat
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from threading import Lock
from typing import Iterator, Optional

log = logging.getLogger(__name__)


# ── A single credential ─────────────────────────────────────────────────
@dataclass
class CredentialSet:
    """One (username, password, key_file) tuple with usage metadata.

    Priority is base + adjustments from success/failure history. Higher
    priority is tried first. Defaults: base=100, +5 per success, -10 per
    fail. Bounded [0, 200].
    """
    username: str
    password: str = field(default="", repr=False)
    key_filename: str = ""           # for SSH
    domain: str = ""                 # for AD / WinRM / SMB
    label: str = ""                  # human-readable note
    priority: int = 100
    last_success_ts: float = 0.0
    last_fail_ts: float = 0.0
    success_count: int = 0
    fail_count: int = 0
    # Optional extra fields for service-specific auth:
    #   community (snmp v1/v2c)
    #   v3_auth_proto, v3_auth_pass, v3_priv_proto, v3_priv_pass, v3_level (snmp v3)
    #   database (postgres / mongo default db)
    #   token (k8s bearer token)
    extra: dict = field(default_factory=dict, repr=False)

    def effective_priority(self) -> int:
        """Priority adjusted by recent history."""
        p = self.priority
        if self.success_count:
            p += min(self.success_count * 5, 50)
        if self.fail_count:
            p -= min(self.fail_count * 10, 50)
        # Boost very-recent successes
        if self.last_success_ts and (time.time() - self.last_success_ts) < 300:
            p += 20
        return max(0, min(200, p))

    def record_success(self) -> None:
        self.last_success_ts = time.time()
        self.success_count += 1

    def record_failure(self) -> None:
        self.last_fail_ts = time.time()
        self.fail_count += 1

    @property
    def is_key_auth(self) -> bool:
        return bool(self.key_filename)

    def redacted(self) -> dict:
        """Dict safe for logs/JSON: every secret-looking value masked."""
        d = asdict(self)
        if d.get("password"):
            d["password"] = "***"
        d["extra"] = _redact_mapping(d.get("extra") or {})
        return d


_SECRET_HINTS = ("pass", "secret", "token", "community", "key", "auth",
                 "cred", "priv", "bearer")


def _redact_mapping(m) -> dict:
    if not isinstance(m, dict):
        return {}
    out = {}
    for k, v in m.items():
        if any(h in str(k).lower() for h in _SECRET_HINTS) and v:
            out[k] = "***"
        elif isinstance(v, dict):
            out[k] = _redact_mapping(v)
        else:
            out[k] = v
    return out


# ── Per-service vault ───────────────────────────────────────────────────
class CredentialVault:
    """Ordered list of CredentialSets for one service category."""

    def __init__(self, service: str,
                  credentials: Optional[list[CredentialSet]] = None):
        self.service = service
        self.credentials: list[CredentialSet] = credentials or []
        self._lock = Lock()

    def add(self, cred: CredentialSet) -> None:
        with self._lock:
            self.credentials.append(cred)

    def __len__(self) -> int:
        return len(self.credentials)

    def __iter__(self) -> Iterator[CredentialSet]:
        """Iterate in current effective-priority order (highest first)."""
        with self._lock:
            ordered = sorted(self.credentials,
                              key=lambda c: -c.effective_priority())
        return iter(ordered)

    def best(self) -> Optional[CredentialSet]:
        """Return the highest-priority cred, or None if empty."""
        with self._lock:
            if not self.credentials:
                return None
            return max(self.credentials,
                       key=lambda c: c.effective_priority())

    def try_in_order(self, attempt_fn) -> Optional[tuple[CredentialSet, dict]]:
        """Try each cred in priority order via attempt_fn(cred).

        attempt_fn should return:
          - A truthy result dict on success (cred.record_success() is called)
          - None / falsy on failure (cred.record_failure() is called)

        Returns (winning_cred, result_dict) or None if all failed.
        """
        for cred in iter(self):
            try:
                result = attempt_fn(cred)
            except Exception as e:
                log.debug("cred attempt crashed for %s %s: %s",
                          self.service, cred.username, e)
                cred.record_failure()
                continue
            if result:
                cred.record_success()
                return (cred, result)
            cred.record_failure()
        return None


# ── Top-level profile (all services) ────────────────────────────────────
class VaultProfile:
    """Top-level vault holding per-service CredentialVaults."""

    def __init__(self):
        self.vaults: dict[str, CredentialVault] = {}
        self._lock = Lock()

    def vault(self, service: str) -> CredentialVault:
        """Get or create the vault for a service."""
        with self._lock:
            v = self.vaults.get(service)
            if v is None:
                v = CredentialVault(service)
                self.vaults[service] = v
            return v

    def add(self, service: str, cred: CredentialSet) -> None:
        self.vault(service).add(cred)

    def services(self) -> list[str]:
        with self._lock:
            return list(self.vaults.keys())

    def __len__(self) -> int:
        return sum(len(v) for v in self.vaults.values())


# ── Persistence ─────────────────────────────────────────────────────────
def _config_path() -> Path:
    env = os.environ.get("EXPLOTICA_CRED_FILE")
    if env:
        return Path(env)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "explotica" / "credentials.json"
    return Path.home() / ".config" / "explotica" / "credentials.json"


class VaultError(RuntimeError):
    """The credential file exists but can't be read/decrypted/parsed."""


# ── Windows DPAPI (no third-party dependency) ───────────────────────────
def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _Blob()
    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if protect:
        ok = fn(ctypes.byref(blob_in), "explotica-credentials", None, None, None,
                CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out))
    else:
        ok = fn(ctypes.byref(blob_in), None, None, None, None,
                CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out))
    if not ok:
        raise VaultError(f"DPAPI {'encrypt' if protect else 'decrypt'} failed "
                         f"(error {ctypes.GetLastError()})")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_available() -> bool:
    return os.name == "nt"


def _decode_file(raw: str, p: Path) -> dict:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise VaultError(f"{p}: expected a JSON object")
    if data.get("protection") == "dpapi":
        if not _dpapi_available():
            raise VaultError(f"{p} is DPAPI-encrypted and can only be read on "
                             "Windows by the user who saved it")
        import base64
        plain = _dpapi(base64.b64decode(data["data"]), protect=False)
        data = json.loads(plain.decode("utf-8"))
        if not isinstance(data, dict):
            raise VaultError(f"{p}: decrypted payload is not a JSON object")
    return data


def load_profile(path: Optional[Path] = None, *, strict: bool = False) -> VaultProfile:
    """Load credentials. Missing file → empty profile.

    A file that exists but is truncated / corrupt / undecryptable is an
    ERROR, not "zero credentials": it raises VaultError when strict=True and
    otherwise logs an error AND records an operator notice, so a scan never
    silently runs unauthenticated because the vault broke.
    """
    profile = VaultProfile()
    p = path or _config_path()
    if not p.exists():
        return profile
    try:
        data = _decode_file(p.read_text(encoding="utf-8"), p)
    except (OSError, ValueError, KeyError, VaultError) as e:
        msg = f"credential file {p} unreadable: {e}"
        if strict:
            raise VaultError(msg) from e
        log.error(msg)
        try:
            from ..core.notices import add_notice
            add_notice("cred_vault", msg + " — continuing WITHOUT stored credentials",
                       "error")
        except Exception:  # noqa: BLE001
            pass
        return profile
    vaults = data.get("vaults") or {}
    if not isinstance(vaults, dict):
        log.error("credential file %s: 'vaults' is not an object", p)
        return profile
    for service, cred_list in vaults.items():
        if not isinstance(cred_list, list):
            continue
        for cred_dict in cred_list:
            try:
                extra = cred_dict.get("extra", {})
                if not isinstance(extra, dict):
                    log.warning("credential in %s/%s: 'extra' is not an object; ignored",
                                p, service)
                    extra = {}
                cs = CredentialSet(
                    username=cred_dict.get("username", ""),
                    password=cred_dict.get("password", ""),
                    key_filename=cred_dict.get("key_filename", ""),
                    domain=cred_dict.get("domain", ""),
                    label=cred_dict.get("label", ""),
                    priority=int(cred_dict.get("priority", 100)),
                    last_success_ts=float(cred_dict.get("last_success_ts", 0.0)),
                    last_fail_ts=float(cred_dict.get("last_fail_ts", 0.0)),
                    success_count=int(cred_dict.get("success_count", 0)),
                    fail_count=int(cred_dict.get("fail_count", 0)),
                    extra=extra,
                )
                profile.add(service, cs)
            except (AttributeError, KeyError, TypeError, ValueError) as e:
                log.warning("skipping malformed credential in %s: %s", p, e)
    return profile


def save_profile(profile: VaultProfile, path: Optional[Path] = None, *,
                 encrypt: Optional[bool] = None) -> Path:
    """Save the profile atomically, owner-only, DPAPI-encrypted on Windows.

    encrypt=None → encrypt whenever DPAPI is available.
    """
    import base64
    p = path or _config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "vaults": {
            service: [asdict(c) for c in vault.credentials]
            for service, vault in profile.vaults.items()
        },
    }
    text = json.dumps(payload, indent=2)
    if encrypt is None:
        encrypt = _dpapi_available()
    if encrypt:
        blob = _dpapi(text.encode("utf-8"), protect=True)
        text = json.dumps({"version": 2, "protection": "dpapi",
                           "data": base64.b64encode(blob).decode("ascii")})
    tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
    # Create owner-only from the start (no window where it's world-readable)
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                 stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    finally:
        if tmp.exists():
            tmp.unlink()
    try:
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return p


# ── Compat helpers — accept legacy {"user":..,"password":..} dict ──────
def cred_set_from_legacy(d: dict) -> CredentialSet:
    """Build a CredentialSet from the old flat-dict form some modules use."""
    return CredentialSet(
        username=d.get("username") or d.get("user") or "",
        password=d.get("password", ""),
        key_filename=d.get("key_filename", ""),
        domain=d.get("domain", ""),
        label=d.get("label", "legacy-import"),
        extra={k: v for k, v in d.items() if k not in (
            "username", "user", "password", "key_filename", "domain", "label"
        )},
    )


def vault_with_legacy(service: str, legacy: dict) -> CredentialVault:
    """One-shot: build a single-cred vault from a legacy dict."""
    v = CredentialVault(service)
    if legacy:
        v.add(cred_set_from_legacy(legacy))
    return v


# ── Module-level convenience ────────────────────────────────────────────
_PROFILE_CACHE: Optional[VaultProfile] = None
_PROFILE_LOCK = Lock()


def get_profile() -> VaultProfile:
    """Return the current process's loaded VaultProfile (lazy)."""
    global _PROFILE_CACHE
    with _PROFILE_LOCK:
        if _PROFILE_CACHE is None:
            _PROFILE_CACHE = load_profile()
        return _PROFILE_CACHE


def reset_profile() -> None:
    """Force reload from disk on next get_profile() call."""
    global _PROFILE_CACHE
    with _PROFILE_LOCK:
        _PROFILE_CACHE = None
