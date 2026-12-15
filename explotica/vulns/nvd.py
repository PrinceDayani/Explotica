"""NVD (National Vulnerability Database) API client with disk cache.

Endpoint: https://services.nvd.nist.gov/rest/json/cves/2.0
Rate limits: 5 req / 30s anonymous, 50 req / 30s with API key.

We use urllib (stdlib only) to avoid adding `requests` as a dependency.
Responses are cached on disk keyed by CPE string with a TTL.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import os
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from concurrent.futures import Future
from pathlib import Path
from threading import Lock, Semaphore
from typing import Optional

from ..core.models import CVE

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# Phase 58: vuln DB cache max-age is 1 day per user requirement. The NVD
# corpus updates daily; stale cache risks missing newly-published CVEs.
# Override via $EXPLOTICA_NVD_TTL_SECONDS env var if you really need longer.
CACHE_TTL_SECONDS = int(os.environ.get(
    "EXPLOTICA_NVD_TTL_SECONDS",
    str(24 * 3600),     # 1 day
))

# Default cache dir: ~/.cache/explotica/nvd  (or env override)
CACHE_DIR = Path(
    os.environ.get("EXPLOTICA_CACHE_DIR",
                   Path.home() / ".cache" / "explotica" / "nvd")
)
CACHE_DIR.mkdir(parents=True, exist_ok=True)

# Rate limiting — semaphore lets multiple HTTPS calls be in-flight up to the
# quota, instead of serializing them through a lock. The bookkeeping lock is
# only held during quota math, not during the actual network call.
_WINDOW = 30.0
_MAX_PER_WINDOW = 5  # anonymous tier
NVD_API_KEY = os.environ.get("NVD_API_KEY")
if NVD_API_KEY:
    _MAX_PER_WINDOW = 50

_quota = Semaphore(_MAX_PER_WINDOW)
_book_lock = Lock()
_call_history: list[float] = []  # timestamps of calls released back


def _acquire_quota_slot() -> None:
    """Block until a slot in the rolling window is free, then take it."""
    _quota.acquire()  # blocks if all slots in use


def _release_quota_slot() -> None:
    """Schedule the slot to be released after WINDOW elapsed since the call.

    Releasing immediately would allow burst-of-N then nothing for 30s. We
    instead delay release so the *rolling* window holds.
    """
    def _delayed_release(ts: float) -> None:
        # Sleep until WINDOW seconds have passed since the call started
        elapsed = time.time() - ts
        if elapsed < _WINDOW:
            time.sleep(_WINDOW - elapsed)
        _quota.release()

    import threading as _t
    ts = time.time()
    with _book_lock:
        _call_history.append(ts)
    _t.Thread(target=_delayed_release, args=(ts,), daemon=True).start()


def _cache_path(cpe: str) -> Path:
    h = hashlib.sha1(cpe.encode()).hexdigest()[:16]
    return CACHE_DIR / f"{h}.json"


def _read_cache(cpe: str) -> Optional[dict]:
    path = _cache_path(cpe)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def _write_cache(cpe: str, data: dict) -> None:
    try:
        _cache_path(cpe).write_text(json.dumps(data), encoding="utf-8")
    except OSError as e:
        log.debug("NVD cache write failed: %s", e)


class NVDLookupError(RuntimeError):
    """An NVD lookup that did not complete. Never equivalent to "no CVEs"."""


class CVELookupResult(list):
    """A list[CVE] that also records whether the lookup actually succeeded.

    Backward compatible with callers that treat the return value as a plain
    list. ``ok`` is False when NVD could not be queried (rate-limit, HTTP
    error, timeout, network failure) or only part of the result set was
    retrieved; in that case an empty list means "unknown", NOT "no CVEs".
    """

    def __init__(self, items=(), *, ok: bool = True,
                 error: Optional[str] = None, cpe: Optional[str] = None):
        super().__init__(items)
        self.ok = ok
        self.error = error
        self.cpe = cpe

    @property
    def failed(self) -> bool:
        return not self.ok


# NVD splits some vendors' letter suffixes into the CPE "update" field:
# OpenSSH 8.2p1 is cpe:...:openssh:8.2:p1, ProFTPD 1.3.5b is ...:1.3.5:b.
# Others keep the letter in the version (OpenSSL 1.0.1f), so this is a
# per-product table rather than a blanket rule.
_UPDATE_SPLIT_RULES: dict[str, re.Pattern] = {
    "openssh": re.compile(r"^(\d+\.\d+)(p\d+)$", re.I),
    "proftpd": re.compile(r"^(\d+\.\d+\.\d+)((?:rc\d+)|[a-z])$", re.I),
}


def split_version_update(vendor: str, product: str,
                         version: str) -> tuple[str, str]:
    """Return (version, update) as NVD's CPE dictionary encodes them."""
    v = (version or "").strip()
    rule = _UPDATE_SPLIT_RULES.get((product or "").strip().lower())
    if rule:
        m = rule.match(v)
        if m:
            return m.group(1), m.group(2).lower()
    return v, "*"


def _build_cpe(vendor: str, product: str, version: str,
               update: str = "*") -> str:
    """Build a CPE 2.3 string. Lowercased; non-ascii stripped."""
    def norm(x: str) -> str:
        return urllib.parse.quote(x.lower().strip())
    upd = norm(update) if update and update != "*" else "*"
    return (f"cpe:2.3:a:{norm(vendor)}:{norm(product)}:{norm(version)}:"
            f"{upd}:*:*:*:*:*:*")


# ── HTTP keep-alive connection pool ───────────────────────────────────────
# Reuse one HTTPSConnection per thread (thread-local) so we don't pay the
# TLS handshake cost (~150ms) on every CVE lookup.

import threading as _threading
_conn_local = _threading.local()
_NVD_HOST = "services.nvd.nist.gov"
_NVD_PATH_BASE = "/rest/json/cves/2.0"


def _get_conn() -> http.client.HTTPSConnection:
    conn = getattr(_conn_local, "conn", None)
    if conn is None:
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(_NVD_HOST, timeout=10,
                                           context=ctx)
        _conn_local.conn = conn
    return conn


def _reset_conn() -> None:
    conn = getattr(_conn_local, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
    _conn_local.conn = None


# 403 is how NVD signals an exhausted anonymous quota; 429 the same for
# keyed clients. Both are transient and must be retried, never read as "0".
_RETRY_STATUSES = frozenset({403, 429, 500, 502, 503, 504})
_RATE_LIMIT_STATUSES = frozenset({403, 429})
_MAX_ATTEMPTS = 4
_MAX_PAGES = 10          # 10 × 2000 results — far beyond any single CPE
_WAIT_TIMEOUT = 600.0    # waiters on another thread's in-flight lookup


def _retry_delay(attempt: int, status: Optional[int],
                 retry_after: Optional[str]) -> float:
    from ..safety_kit.retry import exponential_backoff
    if status in _RATE_LIMIT_STATUSES:
        delay = exponential_backoff(attempt, base=6.0, cap=30.0)
        try:
            if retry_after:
                delay = max(delay, min(60.0, float(retry_after)))
        except ValueError:
            pass
        return delay
    return exponential_backoff(attempt, base=1.0, cap=15.0)


def _request_page(cpe: str, start_index: int = 0,
                  timeout: float = 10.0) -> dict:
    """GET one page of results. Raises NVDLookupError when it can't."""
    params = {"cpeName": cpe}
    if start_index:
        params["startIndex"] = str(start_index)
    path = f"{_NVD_PATH_BASE}?{urllib.parse.urlencode(params)}"
    from ..core.constants import USER_AGENT
    headers = {
        "User-Agent": f"{USER_AGENT} (network-recon-toolkit)",
        "Accept": "application/json",
        "Connection": "keep-alive",
    }
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    last_error = "no attempt made"
    for attempt in range(_MAX_ATTEMPTS):
        status: Optional[int] = None
        retry_after: Optional[str] = None
        _acquire_quota_slot()
        try:
            conn = _get_conn()
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
            status = resp.status
            retry_after = resp.getheader("Retry-After")
        except (http.client.HTTPException, OSError, socket.error) as e:
            last_error = f"network error: {e}"
            _reset_conn()
        else:
            if status == 200:
                try:
                    return json.loads(body.decode("utf-8"))
                except (ValueError, UnicodeDecodeError) as e:
                    last_error = f"invalid JSON from NVD: {e}"
            elif status in _RETRY_STATUSES:
                last_error = (f"HTTP {status} (rate-limited)"
                              if status in _RATE_LIMIT_STATUSES
                              else f"HTTP {status}")
                _reset_conn()
            else:
                raise NVDLookupError(f"HTTP {status}")
        finally:
            _release_quota_slot()
        log.debug("NVD attempt %d/%d for %s failed: %s", attempt + 1,
                  _MAX_ATTEMPTS, cpe, last_error)
        if attempt < _MAX_ATTEMPTS - 1:
            time.sleep(_retry_delay(attempt, status, retry_after))
    raise NVDLookupError(f"{last_error} after {_MAX_ATTEMPTS} attempts")


def _fetch(cpe: str, timeout: float = 10.0) -> tuple[dict, bool]:
    """Fetch every page for `cpe`. Returns (merged_data, complete).

    Raises NVDLookupError if the first page can't be retrieved. A failure on
    a later page returns what was collected with complete=False.
    """
    first = _request_page(cpe, 0, timeout)
    vulns = list(first.get("vulnerabilities") or [])
    try:
        total = int(first.get("totalResults", len(vulns)))
    except (TypeError, ValueError):
        total = len(vulns)
    complete = True
    pages = 1
    while len(vulns) < total:
        if pages >= _MAX_PAGES:
            complete = False
            break
        try:
            page = _request_page(cpe, len(vulns), timeout)
        except NVDLookupError as e:
            log.warning("NVD page %d for %s failed: %s", pages + 1, cpe, e)
            complete = False
            break
        batch = page.get("vulnerabilities") or []
        if not batch:
            complete = False
            break
        vulns.extend(batch)
        pages += 1
    data = dict(first)
    data["vulnerabilities"] = vulns
    data["resultsPerPage"] = len(vulns)
    data["startIndex"] = 0
    log.info("NVD: %s → %d/%d CVE(s) in %d page(s)%s", cpe, len(vulns),
             total, pages, "" if NVD_API_KEY else "  [anon rate-limited]")
    return data, complete


# ── In-process CPE → result cache (per-run dedup) ────────────────────────
# If 20 hosts share the same (vendor, product, version), only ONE thread
# actually hits NVD. Others receive the same result via Future.
_inflight_lock = Lock()
_inflight: dict[str, Future] = {}


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


# Prefer CVSS v3.x (what most advisories and tooling quote), then v4.0
# for CVEs scored only under the new standard, then v2 for old entries.
_METRIC_KEYS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40",
                "cvssMetricV2")
_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"})


def _pick_metric(arr: list) -> dict:
    """Prefer NVD's own (Primary) assessment over CNA-supplied scores."""
    for m in arr:
        if str(m.get("type", "")).lower() == "primary":
            return m
    for m in arr:
        if "nvd@nist.gov" in str(m.get("source", "")):
            return m
    return arr[0]


def _score_from_metrics(metrics: dict) -> tuple[Optional[float], str]:
    for key in _METRIC_KEYS:
        arr = metrics.get(key) or []
        if not arr:
            continue
        m = _pick_metric(arr)
        cvss_data = m.get("cvssData", {}) or {}
        score = cvss_data.get("baseScore")
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None
        severity = str(m.get("baseSeverity")
                       or cvss_data.get("baseSeverity") or "").upper()
        if severity not in _SEVERITIES:
            severity = (_severity_from_score(score) if score is not None
                        else "UNKNOWN")
        return score, severity
    return None, "UNKNOWN"


def _parse_vulns(data: dict) -> list[CVE]:
    out: list[CVE] = []
    seen: set[str] = set()
    for entry in data.get("vulnerabilities", []):
        cve_data = entry.get("cve", {})
        cve_id = cve_data.get("id")
        if not cve_id or cve_id in seen:
            continue
        seen.add(cve_id)

        # Description (English)
        desc = next(
            (d.get("value") for d in cve_data.get("descriptions", [])
             if d.get("lang") == "en"), None
        )
        score, severity = _score_from_metrics(cve_data.get("metrics", {}))
        out.append(CVE(
            id=cve_id,
            severity=severity,
            cvss=score,
            summary=(desc or "")[:280] or None,
            published=cve_data.get("published"),
            source="NVD",
        ))
    # Sort: highest CVSS first
    out.sort(key=lambda c: -(c.cvss or 0))
    return out


def _failure_reason(error: str) -> str:
    e = (error or "").lower()
    if "rate-limited" in e:
        return "rate-limited by NVD (HTTP 403/429)"
    if "timed out" in e or "timeout" in e:
        return "timed out"
    if e.startswith("http"):
        return "NVD returned an HTTP error"
    if "partial" in e:
        return "only part of the result set was retrieved"
    return "network/protocol error"


def _report_failure(vendor: str, product: str, version: str,
                    error: str) -> None:
    log.warning("NVD lookup FAILED for %s:%s:%s — %s (CVE list incomplete)",
                vendor, product, version, error)
    try:
        from ..core.notices import add_notice
        add_notice(
            "nvd",
            "NVD CVE lookup failed (" + _failure_reason(error) + "); the "
            "listed products have incomplete CVE data — this is NOT a "
            "'no CVEs' result",
            "error", target=f"{product} {version}")
    except Exception:  # noqa: BLE001 — reporting must never break a lookup
        pass


def _lookup_uncached(cpe: str) -> CVELookupResult:
    """Hit disk cache then NVD; called inside the inflight-dedup wrapper."""
    cached = _read_cache(cpe)
    if cached is not None:
        n = len(cached.get("vulnerabilities") or [])
        try:
            total = int(cached.get("totalResults", n))
        except (TypeError, ValueError):
            total = n
        if n >= total:
            log.debug("NVD disk-cache hit: %s", cpe)
            return CVELookupResult(_parse_vulns(cached), cpe=cpe)
        # Written by an older, non-paging version — refetch everything.
        log.debug("NVD disk cache for %s holds %d/%d results; refetching",
                  cpe, n, total)

    log.info("NVD lookup: %s", cpe)
    try:
        data, complete = _fetch(cpe)
    except NVDLookupError as e:
        return CVELookupResult([], ok=False, error=str(e), cpe=cpe)
    if not complete:
        # Never cache a partial result set.
        return CVELookupResult(_parse_vulns(data), ok=False,
                               error="partial result set", cpe=cpe)
    _write_cache(cpe, data)
    return CVELookupResult(_parse_vulns(data), cpe=cpe)


def lookup_cves(vendor: str, product: str, version: str,
                update: Optional[str] = None) -> CVELookupResult:
    """Return CVEs matching the given product/version, highest CVSS first.

    The return value is a list (CVELookupResult) — check ``.ok``: when it is
    False the lookup failed or was partial and an empty list means "unknown",
    not "clean". Every failure is also reported via core.notices.

    Cache tiers:
      1. In-process inflight dedup — concurrent callers for the same CPE share
         one query. Only SUCCESSFUL results are kept for the process lifetime;
         failures are dropped so a later call retries.
      2. Disk cache (CACHE_TTL_SECONDS), complete results only.
      3. NVD API (paged, rate-limit aware).
    """
    if not vendor or not product or not version:
        return CVELookupResult()
    if update is None:
        version, update = split_version_update(vendor, product, version)
    cpe = _build_cpe(vendor, product, version, update)

    with _inflight_lock:
        fut = _inflight.get(cpe)
        owner = False
        if fut is None:
            fut = Future()
            _inflight[cpe] = fut
            owner = True

    if owner:
        try:
            result = _lookup_uncached(cpe)
        except Exception as e:  # noqa: BLE001 — surface, don't hide
            result = CVELookupResult([], ok=False, error=str(e), cpe=cpe)
        if not result.ok:
            # Don't cache failures: a later lookup gets a fresh attempt.
            with _inflight_lock:
                if _inflight.get(cpe) is fut:
                    del _inflight[cpe]
            _report_failure(vendor, product, version, result.error or "")
        fut.set_result(result)
        return CVELookupResult(result, ok=result.ok, error=result.error,
                               cpe=cpe)

    try:
        shared = fut.result(timeout=_WAIT_TIMEOUT)
    except Exception as e:  # noqa: BLE001 — includes the wait timeout
        err = f"timed out waiting for in-flight lookup ({e or 'timeout'})"
        _report_failure(vendor, product, version, err)
        return CVELookupResult([], ok=False, error=err, cpe=cpe)
    return CVELookupResult(shared, ok=shared.ok, error=shared.error, cpe=cpe)
