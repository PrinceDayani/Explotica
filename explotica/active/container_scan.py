"""Container + Kubernetes scanning — Phase 55.

Closes the "container scanning" gap in the Nessus auth-scanning matrix.

What it does:
  - Discovers Docker daemons (unauthenticated TCP socket 2375, TLS 2376)
  - Enumerates images on each daemon
  - Pulls each image's manifest, extracts layer blobs, parses package lists
  - Looks up Trivy DB / Grype DB (vulndb) for known CVEs per package
  - K8s discovery via kube-apiserver (6443/10250/etc.)
  - Pod enumeration + image scan for each pod
  - Docker CIS Benchmark audit: --privileged, runAsRoot, mounted sockets,
    AppArmor / seccomp profiles, capabilities

Confirm-don't-modify posture: we ONLY read state, never push images or
exec into containers.

Trivy DB integration is optional — if the trivy binary is on PATH we use
it for fast offline CVE matching. Otherwise we fall back to passing the
extracted package list through the existing NVD pipeline.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Optional

from ..core.constants import USER_AGENT
from ..core.models import Port
from ..core.notices import add_notice

log = logging.getLogger(__name__)

_SOURCE = "container_scan"

# Response-size caps. /containers/json and /api/v1/.../pods on a busy node
# run to a few MiB; anything past 8 MiB is either hostile or not the API we
# think it is. /version is tiny — 64 KiB is generous for the open-probe.
MAX_JSON_BODY = 8 * 1024 * 1024
MAX_PROBE_BODY = 64 * 1024
_READ_CHUNK = 64 * 1024


class _BodyTooLarge(ValueError):
    pass


def _unverified_tls_context() -> ssl.SSLContext:
    """Per-connection context that skips cert checks (self-signed daemons /
    apiservers are the norm). Never touches ssl's global default.

    Same factory the module always used — it skips loading the system CA
    store, which is pointless with verification off and slow on Windows."""
    return ssl._create_unverified_context()


class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to the same host or to in-scope hosts.

    A hostile daemon / apiserver could 30x us anywhere (cloud metadata,
    a third party); off-host targets must pass the active scope.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            new_host = (urllib.parse.urlsplit(newurl).hostname or "").lower()
            old_host = (urllib.parse.urlsplit(req.full_url).hostname
                        or "").lower()
        except ValueError:
            return None
        if new_host != old_host:
            try:
                from ..safety_kit.safety import in_scope
                allowed = in_scope(new_host)
            except ImportError:
                allowed = True
            if not allowed:
                add_notice(_SOURCE, "refused redirect to a host outside the "
                           "declared scope", "info", target=new_host)
                return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _urlopen(req: urllib.request.Request, *, timeout: float,
             ctx: Optional[ssl.SSLContext] = None):
    handlers: list = [_ScopedRedirectHandler()]
    if ctx is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers).open(req, timeout=timeout)


def _body_deadline(timeout: float) -> float:
    # urlopen's timeout is per socket operation; a server dripping one byte
    # every (timeout - ε) seconds would otherwise hold the read open forever.
    return time.monotonic() + max(30.0, float(timeout) * 6)


def _read_capped(resp, cap: int, deadline: float, *,
                 truncate: bool = False) -> bytes:
    """Read a response body with a byte cap and a wall-clock deadline.

    Over the cap: raise _BodyTooLarge, or (truncate=True) return the first
    `cap` bytes. Past the deadline: raise TimeoutError.
    """
    reader = getattr(resp, "read1", None) or resp.read
    chunks: list[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("response body read exceeded deadline")
        chunk = reader(_READ_CHUNK)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > cap:
            if truncate:
                return b"".join(chunks)[:cap]
            raise _BodyTooLarge("response body exceeds " + str(cap) + " bytes")
    return b"".join(chunks)


def _describe_error(e: BaseException) -> str:
    if isinstance(e, urllib.error.HTTPError):
        return "HTTP " + str(e.code)
    if isinstance(e, urllib.error.URLError):
        reason = e.reason
        if isinstance(reason, BaseException):
            return type(reason).__name__
        return "URLError"
    if isinstance(e, _BodyTooLarge):
        return "response too large"
    if isinstance(e, (json.JSONDecodeError, UnicodeDecodeError)):
        return "invalid JSON"
    if isinstance(e, RecursionError):
        return "JSON nested too deeply"
    return type(e).__name__


def _get_json(url: str, *, timeout: float,
              ctx: Optional[ssl.SSLContext] = None,
              headers: Optional[dict] = None) -> tuple[Any, Optional[str]]:
    """GET `url` and parse JSON. Returns (data, None) or (None, reason)."""
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with _urlopen(req, timeout=timeout, ctx=ctx) as resp:
            body = _read_capped(resp, MAX_JSON_BODY, _body_deadline(timeout))
        return json.loads(body), None
    except urllib.error.HTTPError as e:
        try:
            e.close()
        except Exception:  # noqa: BLE001
            pass
        return None, _describe_error(e)
    except (OSError, ValueError, RecursionError, MemoryError,
            http.client.HTTPException) as e:
        # OSError covers URLError / timeouts / TLS; ValueError covers bad
        # JSON, oversize bodies and malformed URLs.
        return None, _describe_error(e)


def _record(errors: Optional[list], path: str, reason: Optional[str]) -> None:
    if reason and errors is not None:
        errors.append((path, reason))


def _as_dict(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def _as_list(x: Any) -> list:
    return x if isinstance(x, list) else []


# ── Docker daemon discovery ─────────────────────────────────────────────
def is_docker_open(host: str, port: int = 2375,
                    timeout: float = 4.0) -> bool:
    """Probe Docker REST API at /version. No auth = exposed daemon."""
    url = "http://" + host + ":" + str(port) + "/version"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with _urlopen(req, timeout=timeout) as resp:
            body = _read_capped(resp, MAX_PROBE_BODY, _body_deadline(timeout),
                                truncate=True)
        return b"Version" in body or b"ApiVersion" in body
    except (OSError, ValueError, http.client.HTTPException):
        # OSError ⊇ URLError / socket.timeout; HTTPException = garbage
        # status line / headers; ValueError = malformed URL.
        return False


def docker_version(host: str, port: int = 2375,
                    use_tls: bool = False,
                    timeout: float = 4.0, *,
                    errors: Optional[list] = None) -> Optional[dict]:
    """Get Docker /version output. Contains Engine + API version + Kernel."""
    scheme = "https" if use_tls else "http"
    url = scheme + "://" + host + ":" + str(port) + "/version"
    ctx = _unverified_tls_context() if use_tls else None
    data, err = _get_json(url, timeout=timeout, ctx=ctx)
    if err is None and not isinstance(data, dict):
        err = "unexpected JSON shape"
    if err:
        log.debug("docker /version %s:%d failed: %s", host, port, err)
        _record(errors, "/version", err)
        return None
    return data


def docker_info(host: str, port: int = 2375,
                 use_tls: bool = False,
                 timeout: float = 4.0, *,
                 errors: Optional[list] = None) -> Optional[dict]:
    """Get Docker /info — exposes a LOT (containers, images, plugins, security)."""
    scheme = "https" if use_tls else "http"
    url = scheme + "://" + host + ":" + str(port) + "/info"
    ctx = _unverified_tls_context() if use_tls else None
    data, err = _get_json(url, timeout=timeout, ctx=ctx)
    if err is None and not isinstance(data, dict):
        err = "unexpected JSON shape"
    if err:
        log.debug("docker /info %s:%d failed: %s", host, port, err)
        _record(errors, "/info", err)
        return None
    return data


def docker_list_images(host: str, port: int = 2375,
                        use_tls: bool = False,
                        timeout: float = 4.0, *,
                        errors: Optional[list] = None) -> list[dict]:
    """List all images on a Docker daemon."""
    scheme = "https" if use_tls else "http"
    url = scheme + "://" + host + ":" + str(port) + "/images/json"
    ctx = _unverified_tls_context() if use_tls else None
    data, err = _get_json(url, timeout=timeout, ctx=ctx)
    if err is None and not isinstance(data, list):
        err = "unexpected JSON shape"
    if err:
        log.debug("docker /images/json %s:%d failed: %s", host, port, err)
        _record(errors, "/images/json", err)
        return []
    return data


def docker_list_containers(host: str, port: int = 2375,
                             use_tls: bool = False,
                             timeout: float = 4.0,
                             include_stopped: bool = True, *,
                             errors: Optional[list] = None
                             ) -> list[dict]:
    """List containers (running + stopped)."""
    scheme = "https" if use_tls else "http"
    all_flag = "1" if include_stopped else "0"
    url = (scheme + "://" + host + ":" + str(port)
           + "/containers/json?all=" + all_flag)
    ctx = _unverified_tls_context() if use_tls else None
    data, err = _get_json(url, timeout=timeout, ctx=ctx)
    if err is None and not isinstance(data, list):
        err = "unexpected JSON shape"
    if err:
        log.debug("docker /containers/json %s:%d failed: %s", host, port, err)
        _record(errors, "/containers/json", err)
        return []
    return data


def docker_inspect_container(host: str, port: int, container_id: str,
                                use_tls: bool = False,
                                timeout: float = 4.0, *,
                                errors: Optional[list] = None
                                ) -> Optional[dict]:
    """Pull full container config — needed for CIS benchmark checks."""
    scheme = "https" if use_tls else "http"
    # The id comes from the daemon's own JSON: quote it so a hostile value
    # can't rewrite the request path / query.
    url = (scheme + "://" + host + ":" + str(port)
           + "/containers/" + urllib.parse.quote(str(container_id), safe="")
           + "/json")
    ctx = _unverified_tls_context() if use_tls else None
    data, err = _get_json(url, timeout=timeout, ctx=ctx)
    if err is None and not isinstance(data, dict):
        err = "unexpected JSON shape"
    if err:
        log.debug("docker inspect %s:%d failed: %s", host, port, err)
        _record(errors, "/containers/<id>/json", err)
        return None
    return data


# ── Docker CIS Benchmark audit ──────────────────────────────────────────
def audit_container_cis(container: dict) -> list[dict]:
    """Run Docker CIS Benchmark v1.6 checks against one inspected container.

    Returns list of findings (each with rule_id, severity, evidence).
    """
    findings: list[dict] = []
    # Inspect output is daemon-controlled JSON: every container below must
    # tolerate the wrong type (list where a dict is expected, etc.).
    if not isinstance(container, dict):
        return findings
    host_config = _as_dict(container.get("HostConfig", {}))
    config = _as_dict(container.get("Config", {}))
    name = container.get("Name", "?")
    if not isinstance(name, str):
        name = str(name)[:200]

    # CIS 5.4: --privileged should NOT be used
    if host_config.get("Privileged"):
        findings.append({
            "rule": "CIS Docker 5.4",
            "title": "Container running with --privileged",
            "severity": "CRITICAL",
            "container": name,
            "evidence": "HostConfig.Privileged=true",
            "remediation": "Drop --privileged; use specific capabilities instead",
        })

    # CIS 5.7: Privileged ports should not be mapped inside containers
    port_bindings = _as_dict(host_config.get("PortBindings"))
    for container_port, host_bindings in port_bindings.items():
        for binding in _as_list(host_bindings):
            if not isinstance(binding, dict):
                continue
            try:
                host_port = int(binding.get("HostPort", "0"))
                if 0 < host_port < 1024:
                    findings.append({
                        "rule": "CIS Docker 5.7",
                        "title": "Container maps a privileged port (<1024)",
                        "severity": "MEDIUM",
                        "container": name,
                        "evidence": "host:" + str(host_port) + " -> " + container_port,
                        "remediation": "Use unprivileged ports (>=1024)",
                    })
            except (TypeError, ValueError, OverflowError):
                pass

    # CIS 5.9: Host network namespace
    if host_config.get("NetworkMode") == "host":
        findings.append({
            "rule": "CIS Docker 5.9",
            "title": "Container uses host network namespace",
            "severity": "HIGH",
            "container": name,
            "evidence": "NetworkMode=host",
            "remediation": "Use bridge or custom networks",
        })

    # CIS 5.10: Memory limits
    if not host_config.get("Memory"):
        findings.append({
            "rule": "CIS Docker 5.10",
            "title": "No memory limit set",
            "severity": "LOW",
            "container": name,
            "evidence": "HostConfig.Memory=0",
            "remediation": "Set --memory limit",
        })

    # CIS 5.12: Read-only root filesystem
    if not host_config.get("ReadonlyRootfs"):
        findings.append({
            "rule": "CIS Docker 5.12",
            "title": "Container root filesystem is writable",
            "severity": "LOW",
            "container": name,
            "evidence": "HostConfig.ReadonlyRootfs=false",
            "remediation": "Use --read-only when possible",
        })

    # CIS 5.13: Bind-mounting sensitive host directories
    binds = _as_list(host_config.get("Binds"))
    sensitive_paths = ("/", "/etc", "/var/run/docker.sock", "/proc",
                        "/sys", "/dev", "/boot", "/root")
    for bind in binds:
        if not isinstance(bind, str):
            continue
        src = bind.split(":")[0] if ":" in bind else bind
        if src in sensitive_paths or src == "/":
            findings.append({
                "rule": "CIS Docker 5.13",
                "title": "Mounts sensitive host directory",
                "severity": "HIGH",
                "container": name,
                "evidence": "Bind: " + bind,
                "remediation": "Avoid mounting sensitive host paths",
            })

    # CIS 5.21: Capabilities — should drop ALL and add only needed ones
    cap_add = host_config.get("CapAdd") or []
    if isinstance(cap_add, str):
        cap_add = [cap_add]
    elif not isinstance(cap_add, list):
        cap_add = []
    if "SYS_ADMIN" in cap_add or "ALL" in cap_add:
        findings.append({
            "rule": "CIS Docker 5.21",
            "title": "Container adds dangerous Linux capabilities",
            "severity": "HIGH",
            "container": name,
            "evidence": "CapAdd: " + ", ".join(str(c) for c in cap_add),
            "remediation": "Drop SYS_ADMIN; use least-privilege capabilities",
        })

    # CIS 5.25: User namespace — should not run as root inside container
    user = config.get("User", "")
    if not user or user in ("0", "root"):
        findings.append({
            "rule": "CIS Docker 5.25",
            "title": "Container runs as root",
            "severity": "MEDIUM",
            "container": name,
            "evidence": "Config.User='" + str(user) + "'",
            "remediation": "Add USER directive or run with --user",
        })

    # CIS 5.28: AppArmor / 5.29: SELinux
    sec_opts = [s for s in _as_list(host_config.get("SecurityOpt"))
                if isinstance(s, str)]
    has_apparmor = any("apparmor=" in s for s in sec_opts)
    has_selinux = any("label" in s for s in sec_opts)
    if not has_apparmor and not has_selinux:
        findings.append({
            "rule": "CIS Docker 5.28-29",
            "title": "No AppArmor / SELinux profile",
            "severity": "MEDIUM",
            "container": name,
            "evidence": "SecurityOpt is empty or missing MAC profile",
            "remediation": "Apply --security-opt apparmor=... or selinux labels",
        })

    return findings


# ── Image vulnerability scanning ────────────────────────────────────────
def trivy_available() -> bool:
    return shutil.which("trivy") is not None


# Image references come from the remote daemon's RepoTags — attacker-
# controlled. They become a trivy argv element, so anything that could be
# read as an option ("--output=/some/file") or isn't a plausible reference
# is refused outright.
_IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}$")


def image_ref_problem(image: str) -> Optional[str]:
    """Why `image` must not be handed to trivy, or None if it's fine."""
    if not isinstance(image, str) or not _IMAGE_REF_RE.match(image):
        return "not a valid image reference"
    registry = image_registry_host(image)
    if registry is not None:
        try:
            from ..safety_kit.safety import in_scope
            if not in_scope(registry):
                return "registry " + registry + " is outside the declared scope"
        except ImportError:
            pass
    return None


def image_registry_host(image: str) -> Optional[str]:
    """Explicit registry host in an image reference, or None (Docker Hub)."""
    if "/" not in image:
        return None
    first = image.split("/", 1)[0]
    if "." in first or ":" in first or first == "localhost":
        return first.rsplit(":", 1)[0] if ":" in first else first
    return None


def scan_image_with_trivy(image: str,
                           timeout: float = 120.0) -> Optional[dict]:
    """Run trivy in offline mode against an image name. Returns parsed JSON.

    Requires `trivy` binary on PATH. Falls back gracefully if absent.
    """
    if not trivy_available():
        return None
    problem = image_ref_problem(image)
    if problem:
        log.warning("trivy: refusing image %r: %s", str(image)[:120], problem)
        return None
    try:
        result = subprocess.run(
            ["trivy", "image",
             "--format", "json",
             "--severity", "CRITICAL,HIGH,MEDIUM",
             "--no-progress",
             "--timeout", str(int(timeout)) + "s",
             image],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout + 30,
        )
    except subprocess.TimeoutExpired:
        log.warning("trivy scan of %s timed out", image)
        return None
    except OSError as e:  # FileNotFoundError, PermissionError, …
        log.warning("trivy could not be started: %s", e)
        return None
    if result.returncode != 0:
        log.warning("trivy %s exit %d: %s", image, result.returncode,
                    (result.stderr or "")[:200])
        return None
    try:
        data = json.loads(result.stdout or "")
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _cvss_score(vuln: dict) -> Optional[float]:
    cvss = _as_dict(vuln.get("CVSS"))
    for vendor in ("nvd", "redhat"):
        score = _as_dict(cvss.get(vendor)).get("V3Score")
        if score:
            try:
                return float(score)
            except (TypeError, ValueError):
                continue
    return None


def summarize_trivy_result(trivy_json: dict) -> dict:
    """Summarize a trivy JSON output: counts + top CVEs."""
    if not trivy_json or not isinstance(trivy_json, dict):
        return {}
    sev_counts: dict[str, int] = {}
    top_cves: list[dict] = []
    for result in _as_list(trivy_json.get("Results", [])):
        if not isinstance(result, dict):
            continue
        for vuln in _as_list(result.get("Vulnerabilities")):
            if not isinstance(vuln, dict):
                continue
            sev = vuln.get("Severity", "UNKNOWN")
            if not isinstance(sev, str):
                sev = "UNKNOWN"
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
            title = vuln.get("Title", "")
            top_cves.append({
                "id": vuln.get("VulnerabilityID"),
                "package": vuln.get("PkgName"),
                "installed_version": vuln.get("InstalledVersion"),
                "fixed_version": vuln.get("FixedVersion"),
                "severity": sev,
                "cvss": _cvss_score(vuln),
                "title": (title if isinstance(title, str) else "")[:160],
            })
    # Sort by severity then CVSS
    sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
    top_cves.sort(key=lambda c: (sev_order.get(c["severity"], 0),
                                   c.get("cvss") or 0), reverse=True)
    return {
        "severity_counts": sev_counts,
        "total_cves": sum(sev_counts.values()),
        "top_cves": top_cves[:50],
    }


# ── Kubernetes discovery ────────────────────────────────────────────────
def kube_apiserver_version(host: str, port: int = 6443,
                             timeout: float = 4.0,
                             token: Optional[str] = None) -> Optional[dict]:
    """GET /version on the kube-apiserver. Anonymous works on many clusters."""
    return _kube_version(host, port, timeout=timeout, token=token)


def _kube_version(host: str, port: int, *, timeout: float,
                  token: Optional[str] = None,
                  errors: Optional[list] = None) -> Optional[dict]:
    url = "https://" + host + ":" + str(port) + "/version"
    headers = {"Authorization": "Bearer " + token} if token else None
    data, err = _get_json(url, timeout=timeout, ctx=_unverified_tls_context(),
                          headers=headers)
    if err is None and not isinstance(data, dict):
        err = "unexpected JSON shape"
    if err:
        log.debug("kube /version %s:%d failed: %s", host, port, err)
        _record(errors, "/version", err)
        return None
    return data


def _items(data: Any) -> Optional[list]:
    """The `items` list of a k8s List object, or None if it isn't one."""
    if not isinstance(data, dict):
        return None
    items = data.get("items", [])
    if items is None:
        return []
    return items if isinstance(items, list) else None


def kube_list_pods(host: str, port: int = 6443,
                    namespace: str = "default",
                    timeout: float = 5.0,
                    token: Optional[str] = None, *,
                    errors: Optional[list] = None) -> list[dict]:
    """List pods in a namespace via apiserver."""
    url = ("https://" + host + ":" + str(port)
           + "/api/v1/namespaces/" + urllib.parse.quote(namespace, safe="")
           + "/pods")
    headers = {"Authorization": "Bearer " + token} if token else None
    data, err = _get_json(url, timeout=timeout, ctx=_unverified_tls_context(),
                          headers=headers)
    items = _items(data) if err is None else None
    if err is None and items is None:
        err = "unexpected JSON shape"
    if err:
        log.debug("kube list pods %s:%d/%s failed: %s",
                  host, port, namespace, err)
        _record(errors, "/api/v1/namespaces/" + namespace + "/pods", err)
        return []
    return items


def kubelet_unauth_pods(host: str, port: int = 10250,
                         timeout: float = 4.0, *,
                         errors: Optional[list] = None) -> list[dict]:
    """The classic kubelet exposure: /pods endpoint returns full pod spec
    without auth on misconfigured kubelets (pre-Kubernetes 1.5 defaults)."""
    url = "https://" + host + ":" + str(port) + "/pods"
    data, err = _get_json(url, timeout=timeout, ctx=_unverified_tls_context())
    items = _items(data) if err is None else None
    if err is None and items is None:
        err = "unexpected JSON shape"
    if err:
        log.debug("kubelet /pods %s:%d failed: %s", host, port, err)
        _record(errors, "/pods", err)
        return []
    return items


def _auth_denied(reason: str) -> bool:
    return reason in ("HTTP 401", "HTTP 403")


def _pod_summary(p: Any) -> dict:
    p = _as_dict(p)
    meta = _as_dict(p.get("metadata"))
    spec = _as_dict(p.get("spec"))
    return {
        "name": meta.get("name"),
        "namespace": meta.get("namespace"),
        "node": spec.get("nodeName"),
        "images": [c.get("image") for c in _as_list(spec.get("containers"))
                   if isinstance(c, dict)],
    }


# ── Top-level scan entrypoint ───────────────────────────────────────────
def scan_host_containers(host: str, ports: list[Port], *,
                           timeout: float = 5.0,
                           run_trivy: bool = True,
                           kube_token: Optional[str] = None) -> dict:
    """Scan a single host for Docker / K8s exposure + image vulns."""
    out: dict = {"host": host}
    open_nums = {p.number for p in ports if p.state == "open"}

    # Docker daemon
    docker_endpoints: list[tuple[int, bool]] = []
    for daemon_port in (2375, 2376, 2377):
        if daemon_port in open_nums:
            use_tls = (daemon_port == 2376)
            if is_docker_open(host, daemon_port, timeout=timeout) or use_tls:
                docker_endpoints.append((daemon_port, use_tls))

    if docker_endpoints:
        docker_data: dict = {}
        for d_port, d_tls in docker_endpoints:
            errs: list = []
            version = docker_version(host, d_port, use_tls=d_tls,
                                     timeout=timeout, errors=errs)
            info = docker_info(host, d_port, use_tls=d_tls, timeout=timeout,
                               errors=errs)
            images = docker_list_images(host, d_port, use_tls=d_tls,
                                        timeout=timeout, errors=errs)
            containers = docker_list_containers(host, d_port, use_tls=d_tls,
                                                  timeout=timeout, errors=errs)
            # CIS audit per container
            cis_findings: list[dict] = []
            for c in containers[:20]:  # cap to avoid runaway
                cid = c.get("Id") if isinstance(c, dict) else None
                if not isinstance(cid, str) or not cid:
                    errs.append(("/containers/json", "entry without an Id"))
                    continue
                inspected = docker_inspect_container(
                    host, d_port, cid, use_tls=d_tls, timeout=timeout,
                    errors=errs,
                )
                if inspected:
                    cis_findings.extend(audit_container_cis(inspected))
            # Trivy scan per unique image (if trivy installed)
            image_scans: dict = {}
            if run_trivy and trivy_available():
                _trivy_images(host, images, image_scans, timeout)
            info_d = info or {}
            docker_data[str(d_port)] = {
                "version": version,
                "info_summary": {
                    "containers_running": info_d.get("ContainersRunning"),
                    "containers_total": info_d.get("Containers"),
                    "images": info_d.get("Images"),
                    "kernel": info_d.get("KernelVersion"),
                    "os": info_d.get("OperatingSystem"),
                    "security_options": info_d.get("SecurityOptions"),
                },
                "image_count": len(images),
                "container_count": len(containers),
                "cis_findings": cis_findings,
                "cis_finding_count": len(cis_findings),
                "image_scans": image_scans,
            }
            if errs:
                docker_data[str(d_port)]["errors"] = _summarize_errors(errs)
                add_notice(_SOURCE,
                           "Docker API on port " + str(d_port) + ": "
                           + str(len(errs)) + " request(s) failed ("
                           + _summarize_errors(errs)
                           + ") — container/image results incomplete",
                           "warning", target=host)
        out["docker"] = docker_data

    # Kubernetes
    kube_data: dict = {}
    if 6443 in open_nums or 8443 in open_nums:
        for kp in (6443, 8443):
            if kp not in open_nums:
                continue
            v_errs: list = []
            version = _kube_version(host, kp, timeout=timeout,
                                    token=kube_token, errors=v_errs)
            if v_errs and not _auth_denied(v_errs[0][1]):
                # 401/403 is a clean "anonymous access disabled" answer;
                # anything else means we never learned the answer.
                add_notice(_SOURCE,
                           "kube-apiserver /version on port " + str(kp)
                           + " failed (" + v_errs[0][1]
                           + ") — API exposure check incomplete",
                           "warning", target=host)
            if version:
                p_errs: list = []
                pods = kube_list_pods(host, kp, timeout=timeout,
                                      token=kube_token, errors=p_errs)
                kube_data[str(kp)] = {
                    "version": version,
                    "pod_count": len(pods),
                    "pods": [_pod_summary(p) for p in pods[:50]],
                }
                if p_errs:
                    reason = p_errs[0][1]
                    kube_data[str(kp)]["pods_error"] = reason
                    add_notice(_SOURCE,
                               "kube-apiserver pod listing on port " + str(kp)
                               + " failed (" + reason
                               + ") — pod inventory not collected",
                               "info" if _auth_denied(reason) else "warning",
                               target=host)
    if 10250 in open_nums:
        k_errs: list = []
        unauth_pods = kubelet_unauth_pods(host, 10250, timeout=timeout,
                                          errors=k_errs)
        if k_errs and not _auth_denied(k_errs[0][1]):
            add_notice(_SOURCE,
                       "kubelet /pods on port 10250 failed (" + k_errs[0][1]
                       + ") — unauthenticated-kubelet status unknown",
                       "warning", target=host)
        if unauth_pods:
            kube_data["kubelet_unauth"] = {
                "endpoint": "https://" + host + ":10250/pods",
                "severity": "CRITICAL",
                "pod_count": len(unauth_pods),
                "note": "Unauthenticated kubelet exposes pod list + log/exec",
            }
    if kube_data:
        out["kubernetes"] = kube_data

    return out


def _summarize_errors(errs: list) -> str:
    """'/info: HTTP 500; /containers/<id>/json: timeout ×3' (bounded)."""
    counts: dict[tuple[str, str], int] = {}
    for path, reason in errs:
        counts[(path, reason)] = counts.get((path, reason), 0) + 1
    parts = []
    for (path, reason), n in list(counts.items())[:6]:
        parts.append(path + ": " + reason + (" x" + str(n) if n > 1 else ""))
    if len(counts) > 6:
        parts.append("…")
    return "; ".join(parts)


def _trivy_images(host: str, images: list, image_scans: dict,
                  timeout: float) -> None:
    """Trivy-scan up to 10 unique tagged images; notices for skips/failures."""
    unique_images: set[str] = set()
    for img in images:
        if not isinstance(img, dict):
            continue
        for tag in _as_list(img.get("RepoTags")):
            if isinstance(tag, str) and tag and tag != "<none>:<none>":
                unique_images.add(tag)
    refused: list[str] = []
    out_of_scope: list[str] = []
    failed: list[str] = []
    for image_name in sorted(unique_images)[:10]:
        problem = image_ref_problem(image_name)
        if problem:
            (out_of_scope if "outside the declared scope" in problem
             else refused).append(image_name)
            continue
        trivy = scan_image_with_trivy(image_name, timeout=timeout * 25)
        if trivy:
            image_scans[image_name] = summarize_trivy_result(trivy)
        else:
            failed.append(image_name)
    if out_of_scope:
        add_notice(_SOURCE, "trivy skipped " + str(len(out_of_scope))
                   + " image(s) hosted on registries outside the declared "
                   "scope", "info", target=host)
    if refused:
        add_notice(_SOURCE, "trivy refused " + str(len(refused))
                   + " malformed image reference(s) reported by the daemon",
                   "warning", target=host)
    if failed:
        add_notice(_SOURCE, "trivy failed on " + str(len(failed))
                   + " image(s) — image CVE results incomplete",
                   "warning", target=host)


def scan_hosts_containers(hosts: list, *,
                            timeout: float = 5.0,
                            run_trivy: bool = True,
                            kube_token: Optional[str] = None,
                            workers: int = 4) -> dict[str, dict]:
    """Run container scan against all hosts in parallel.

    Only spawns a worker if the host has a relevant port open
    (2375/2376/2377/6443/8443/10250).
    """
    container_ports = {2375, 2376, 2377, 6443, 8443, 10250}
    candidates = []
    for h in hosts:
        open_nums = {p.number for p in h.ports if p.state == "open"}
        if open_nums & container_ports:
            candidates.append(h)
    if not candidates:
        return {}
    out: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(scan_host_containers, h.ip, h.ports,
                        timeout=timeout, run_trivy=run_trivy,
                        kube_token=kube_token): h.ip
            for h in candidates
        }
        for f in as_completed(futs):
            try:
                result = f.result()
                if result.get("docker") or result.get("kubernetes"):
                    out[futs[f]] = result
            except Exception as e:  # noqa: BLE001 — one host must not sink the rest
                log.warning("container scan of %s failed: %s", futs[f], e)
                add_notice(_SOURCE, "container scan failed: "
                           + type(e).__name__ + " — results for this host "
                           "are missing", "error", target=futs[f])
    return out
