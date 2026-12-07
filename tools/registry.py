"""Central catalog of PirateCrew's intervention tools.

Two groups:
- MANDATORY_TOOLS : tools injected into ALL intervention agents
  (audit + scope check).
- TOOL_CATALOG    : conditional tools indexed by domain (network, web, ad),
                    injected on the fly by the build_task_agent factory.

Security:
- subprocess with shell=False and list arguments (no shell injection).
- target validation (metacharacter rejection) AND authorization-scope check at
  the SAME choke point: `_validate_target` calls `assert_in_scope`, so no tool
  can touch a target outside the allowlist (single chokepoint, see design R4).
- timeouts everywhere.
- every action is logged to audit.log.

For authorized targets only (HTB lab, personal VM, consented audit scope).
"""

import os
import re
import socket
import shutil
import subprocess
import http.client
from datetime import datetime
from html.parser import HTMLParser
from urllib.parse import urlparse, urljoin, parse_qsl, quote

from langchain_core.tools import tool

from scope import assert_in_scope, ScopeError, _audit_escape
from state.world_model import WorldModel, Credential, Session, vector_rejection_reason

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUDIT_LOG = os.path.join(PROJECT_ROOT, "audit.log")

# Hostnames, IPv4, IPv6 (':' is allowed for IPv6). Nothing else.
_TARGET_RE = re.compile(r"^[A-Za-z0-9._:-]+$")

# Common ports tested as a fallback when nmap is missing.
COMMON_PORTS = [21, 22, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5985, 8080]


# --------------------------------------------------------------------------- #
# Internal helpers (not exposed as tools)
# --------------------------------------------------------------------------- #
def _audit(action: str, detail: str = "") -> str:
    """Timestamped append to audit.log. Never blocking. Neutralizes CR/LF
    (both action AND detail are often agent-controlled): prevents forging a
    fake audit line."""
    line = f"{datetime.now().isoformat(timespec='seconds')} | {_audit_escape(action)} | {_audit_escape(detail)}\n"
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass
    return line


def _validate_target(target: str) -> str:
    """Normalize, validate and CHECK THE SCOPE of a target.

    Single chokepoint: first the syntactic filter (metacharacter rejection),
    then `assert_in_scope` (fail-closed: raises `ScopeError` if no scope is
    active or the target is outside the allowlist). Returns the normalized IP
    returned by `assert_in_scope`. No implicit default: an empty target is
    refused (`ScopeError`), never replaced by a host the operator did not name.
    """
    target = (target or "").strip()
    if not target:
        raise ScopeError("Target refused: no target given")
    if not _TARGET_RE.match(target):
        raise ValueError(f"Invalid target (disallowed characters): {target!r}")
    return assert_in_scope(target)


def _run_rc(cmd_list, timeout: int = 120) -> tuple[int | None, str]:
    """Bounded, audited subprocess.run returning `(returncode, output)`. Does not raise.

    The return code is exposed so a caller (`offense.netns.run_isolated`) can tell a
    GNU `timeout` kill (124, or 137 after `-k`) from a normal exit; `_run` keeps the
    plain-string contract for the registry's tool wrappers. On `FileNotFoundError`
    the code is 127, on an outer `TimeoutExpired` it is 124 (same as GNU timeout).

    audit.log gets only the STRUCTURAL fact (which binary ran), never the
    rendered argv: a tool argument can carry a credential (`smbclient -U u%pass`)
    or target data, and audit.log is the artifact meant to stay secret-free.
    """
    binary = cmd_list[0] if cmd_list else "?"
    _audit("RUN", binary)
    try:
        proc = subprocess.run(
            cmd_list,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            stdin=subprocess.DEVNULL,   # C1: a tool reading stdin (ffuf/nikto) must not block
        )
    except FileNotFoundError:
        msg = f"Binary not found: {cmd_list[0]!r} (missing from PATH). Install it to use this tool."
        _audit("ERROR", msg)
        return (127, msg)
    except subprocess.TimeoutExpired:
        msg = f"Timeout exceeded ({timeout}s) for: {' '.join(cmd_list)}"
        _audit("TIMEOUT", f"{binary} ({timeout}s)")  # structural only, never the rendered argv
        return (124, msg)
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    return (proc.returncode, output or "(no output)")


def _run(cmd_list, timeout: int = 120) -> str:
    """Bounded, audited subprocess.run. Does not raise: returns a message on failure.
    Thin string wrapper over `_run_rc` (return code discarded) for the tool wrappers."""
    return _run_rc(cmd_list, timeout)[1]


def _audit_url(url: str) -> str:
    """URL reduced to its structural parts for audit.log — scheme, host, port,
    path — dropping userinfo (`http://user:pass@…`) and the query/fragment,
    where a token or credential can hide. audit.log must stay secret-free."""
    try:
        parsed = urlparse(url if "://" in (url or "") else "http://" + (url or ""))
    except ValueError:
        return "(url)"
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{host}{port}{parsed.path or ''}"


# --------------------------------------------------------------------------- #
# Mandatory tools: audit + scope check
# --------------------------------------------------------------------------- #
@tool
def log_audit_event(action: str, detail: str = "") -> str:
    """Log a timestamped audit action to audit.log.
    Call it to trace each sensitive step of a mission (target, decision, finding)."""
    _audit(f"AGENT:{action}", detail)
    return f"Event logged: {action} — {detail}"


@tool
def scope_check(target: str) -> str:
    """Check whether a target is INSIDE the authorization scope, without running anything.
    Returns "in-scope" (with the resolved IP) or "OUT OF SCOPE"."""
    try:
        ip = assert_in_scope(target)
    except ScopeError as exc:
        return f"{target} → OUT OF SCOPE (refused): {exc}"
    return f"{target} → in-scope ({ip})"


# --------------------------------------------------------------------------- #
# Domain: network
# --------------------------------------------------------------------------- #
@tool
def nmap_scan(target: str, mode: str = "quick") -> str:
    """Scan an AUTHORIZED target with nmap.
    mode='quick' (-T4 -F) for a fast scan of common ports,
    mode='aggressive' (-T4 -A) for version/OS/script detection.
    Returns the raw nmap output (open ports and services)."""
    target = _validate_target(target)
    if shutil.which("nmap") is None:
        msg = ("nmap is not installed/available on this machine. "
               "Use tcp_port_check as a fallback, or install nmap for a full scan.")
        _audit("SKIP", f"nmap_scan {target}: {msg}")
        return msg
    flags = ["-T4", "-A"] if mode == "aggressive" else ["-T4", "-F"]
    return _run(["nmap", *flags, target], timeout=300)


@tool
def tcp_port_check(target: str, port: int) -> str:
    """Test whether a TCP port is open on an AUTHORIZED target.
    Pure-Python socket: works without any external tool. Serves as a fallback for nmap."""
    try:
        target = _validate_target(target)
    except ScopeError as exc:
        return f"{target} → outside the authorization scope, test refused ({exc})"
    try:
        port = int(port)
    except (TypeError, ValueError):
        return f"Invalid port: {port!r}"
    _audit("TCP_CHECK", f"{target}:{port}")
    try:
        with socket.create_connection((target, port), timeout=5):
            return f"{target}:{port} → OPEN"
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        return f"{target}:{port} → closed/unreachable ({type(exc).__name__})"


# --------------------------------------------------------------------------- #
# Domain: web
# --------------------------------------------------------------------------- #
@tool
def http_fingerprint(url: str) -> str:
    """Fetch the HTTP status code and revealing headers (Server, X-Powered-By, …)
    of an AUTHORIZED URL. Prepends http:// if the scheme is missing. Stdlib only."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    ip = _validate_target(host)  # filter + scope; we contact the VERIFIED IP, not the hostname
    _audit("HTTP_FINGERPRINT", _audit_url(url))
    is_https = parsed.scheme == "https"
    conn_cls = http.client.HTTPSConnection if is_https else http.client.HTTPConnection
    port = parsed.port or (443 if is_https else 80)
    path = parsed.path or "/"
    try:
        # Connect to the IP validated by the scope check (scope.py contract: use
        # the returned IP, never the re-resolved hostname). The original hostname
        # is only used as the Host header, to target the right vhost.
        conn = conn_cls(ip, port, timeout=8)
        conn.request("HEAD", path, headers={"Host": host})
        resp = conn.getresponse()
        headers = dict(resp.getheaders())
        status, reason = resp.status, resp.reason
        conn.close()
    except Exception as exc:  # noqa: BLE001 - report any network error cleanly
        return f"Connection to {url} failed ({type(exc).__name__}: {exc})"
    revealing = {
        k: v for k, v in headers.items()
        if k.lower() in ("server", "x-powered-by", "x-aspnet-version", "via", "x-generator")
    }
    return (f"{url} → HTTP {status} {reason}\n"
            f"Revealing headers: {revealing or '(none)'}")


@tool
def http_get(url: str) -> str:
    """Fetch the BODY of an AUTHORIZED URL (GET request), capped at 64 KB, with the
    status code. Lets you READ a directory listing or a served file
    (unlike http_fingerprint, which only returns headers). Prepends
    http:// if the scheme is missing. Stdlib only."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    ip = _validate_target(host)  # filter + scope; we contact the VERIFIED IP
    _audit("HTTP_GET", _audit_url(url))
    is_https = parsed.scheme == "https"
    conn_cls = http.client.HTTPSConnection if is_https else http.client.HTTPConnection
    port = parsed.port or (443 if is_https else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    try:
        conn = conn_cls(ip, port, timeout=8)
        conn.request("GET", path, headers={"Host": host})
        resp = conn.getresponse()
        status, reason = resp.status, resp.reason
        body = resp.read(65536)  # capped body: avoids ingesting a huge file
        conn.close()
    except Exception as exc:  # noqa: BLE001 - report any network error cleanly
        return f"Connection to {url} failed ({type(exc).__name__}: {exc})"
    return f"{url} → HTTP {status} {reason}\n{_decode_body(body)}"


def _decode_body(body) -> str:
    """Decode an HTTP body to text honoring the byte-order mark (BOM):
    UTF-16 LE/BE and UTF-8-BOM are common on the Windows side (exports, PowerShell) and
    came out as gibberish with forced utf-8 decoding. Fallback: utf-8. Never raises."""
    if not isinstance(body, (bytes, bytearray)):
        return str(body)
    b = bytes(body)
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):          # UTF-16 BOM: .decode consumes it and detects byte order
        return b.decode("utf-16", errors="replace")
    if b[:3] == b"\xef\xbb\xbf":                      # UTF-8 BOM
        return b.decode("utf-8-sig", errors="replace")
    return b.decode("utf-8", errors="replace")


_HREF_RE = re.compile(r"""href\s*=\s*["']([^"']*)["']""", re.IGNORECASE)


def _listing_links(html: str) -> list[str]:
    """Relative links (files/folders) of an http.server directory index.
    Drops sort links (`?`), absolute links (`/`, `http`), anchors (`#`) and the parent
    (`..`). Deduplicated, order preserved."""
    out: list[str] = []
    for m in _HREF_RE.finditer(html or ""):
        href = m.group(1).strip()
        if not href or href.startswith(("?", "/", "http", "#")) or ".." in href:
            continue
        if href not in out:
            out.append(href)
    return out


@tool
def http_get_listing(url: str) -> str:
    """Read an AUTHORIZED HTTP directory index AND the contents of the listed files
    (20 max). Reuses http_get: scope validation is inherited."""
    root = http_get.invoke({"url": url})
    base = url if url.endswith("/") else url + "/"
    parts = [root]
    for name in _listing_links(root)[:20]:
        body = http_get.invoke({"url": base + name})
        parts.append(f"=== {name} ===\n{body}")
    return "\n\n".join(parts)


class _CrawlParser(HTMLParser):
    """Collects <a href> and <form> (action, method, field names). Never raises on bad HTML."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.forms: list[dict] = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and "href" in a:
            self.hrefs.append(a["href"].strip())
        elif tag == "form":
            self._form = {"action": a.get("action", "").strip(),
                          "method": (a.get("method") or "GET").upper(), "fields": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = a.get("name", "").strip()
            if name and name not in self._form["fields"]:
                self._form["fields"].append(name)

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def _crawl_local_path(ref: str, base_path: str):
    """Resolve `ref` against `base_path` into a same-host absolute path (with query), or None.
    Refuses anything carrying a scheme/host (external, protocol-relative, mailto:...),
    anchors and `..`: the crawler stays on the service's own host."""
    ref = (ref or "").strip()
    if not ref or ref.startswith("#") or ".." in ref:
        return None
    u = urlparse(ref)
    if u.scheme or u.netloc or (":" in ref.split("?", 1)[0].split("/", 1)[0]):
        return None
    return urljoin(base_path or "/", ref.split("#", 1)[0])


def _crawl_candidates(html: str, base_path: str) -> tuple[list[dict], list[str]]:
    """(candidates, hrefs) of a page, parsed once: query-string links (one candidate per
    parameter, `path` without `&`) and form fields; candidates rejected by the shared
    vector validator are dropped. Pure, no network. Same-host only."""
    parser = _CrawlParser()
    try:
        parser.feed(html or "")
    except Exception:  # noqa: BLE001 - malformed HTML must not break the crawl
        pass
    out: list[dict] = []

    def add(c):
        if c not in out and vector_rejection_reason(c["path"], c["param"], c["method"]) is None:
            out.append(c)

    for href in parser.hrefs:
        full = _crawl_local_path(href, base_path)
        if not full or "?" not in full:
            continue
        path_only, query = full.split("?", 1)
        for name, value in parse_qsl(query, keep_blank_values=True):
            add({"kind": "url-param", "path": f"{path_only.lstrip('/')}?{name}={quote(value, safe='')}",
                 "param": name, "method": "GET"})
    for form in parser.forms:
        full = _crawl_local_path(form["action"], base_path) if form["action"] else (base_path or "/")
        if not full:
            continue
        path_only = full.split("?", 1)[0].lstrip("/")
        for name in form["fields"]:
            p = path_only if form["method"] == "POST" else f"{path_only}?{name}=1"
            add({"kind": "form", "path": p, "param": name, "method": form["method"]})
    return out, parser.hrefs


@tool
def http_crawl(url: str, max_pages: int = 20) -> str:
    """Crawl an AUTHORIZED web service (bounded, same host only) and list candidate attack
    loci: links with query parameters and form fields. Reuses http_get: scope validation
    is inherited. Never follows external or out-of-scope links. Stdlib only."""
    try:
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        parsed = urlparse(url)
        root = f"{parsed.scheme}://{parsed.netloc}"
        try:
            budget = max(1, min(int(max_pages), 50))
        except (TypeError, ValueError):
            budget = 20
        _audit("HTTP_CRAWL", _audit_url(url))
        queue = [parsed.path or "/"]
        seen: set[str] = set()
        found: list[dict] = []
        fetched = 0
        while queue and fetched < budget:
            path = queue.pop(0)
            if path in seen:
                continue
            seen.add(path)
            resp = http_get.invoke({"url": root + path})
            fetched += 1
            head, _, body = str(resp).partition("\n")
            if "→ HTTP " not in head:
                continue  # connection failure message: nothing to parse
            cands, hrefs = _crawl_candidates(body, path)
            for c in cands:
                if c not in found:
                    found.append(c)
            for href in hrefs:
                full = _crawl_local_path(href, path)
                if full:
                    page = full.split("?", 1)[0]
                    if page not in seen and page not in queue:
                        queue.append(page)
        if not found:
            return f"{url} → crawl: {fetched} page(s), no candidate locus found"
        lines = [f"{url} → crawl: {fetched} page(s), {len(found)} candidate locus(i)"]
        lines += [f"- [{c['kind']}] {c['method']} {c['path']} (param={c['param']})" for c in found]
        return "\n".join(lines)
    except Exception as exc:  # noqa: BLE001 - a tool never raises (includes ScopeError)
        return f"Crawl of {url} refused or failed ({type(exc).__name__}: {exc})"


# --------------------------------------------------------------------------- #
# Domain: ad (Active Directory / SMB)
# --------------------------------------------------------------------------- #
@tool
def smb_port_probe(target: str) -> str:
    """Check whether the SMB (445) and NetBIOS (139) ports are open on an AUTHORIZED target.
    Hint of Active Directory / file-sharing surface. Pure-Python socket."""
    try:
        target = _validate_target(target)
    except ScopeError as exc:
        return f"{target} → outside the authorization scope, probe refused ({exc})"
    _audit("SMB_PROBE", target)
    results = []
    for port in (445, 139):
        try:
            with socket.create_connection((target, port), timeout=5):
                results.append(f"{port}=OPEN")
        except OSError:
            results.append(f"{port}=closed")
    summary = ", ".join(results)
    lead = ""
    if "445=OPEN" in summary:
        lead = ("\nSMB exposed → AUTHORIZED enumeration leads: null sessions, share listing, "
                "user enumeration (e.g. enum4linux, smbclient -L). No automatic exploitation.")
    return f"SMB/NetBIOS on {target}: {summary}{lead}"


@tool
def smb_list_shares(target: str) -> str:
    """List the SMB shares of an AUTHORIZED target via `smbclient` (null session, -N).
    Requires the `smbclient` binary (available on Kali). AUTHORIZED enumeration
    only; no writes, no exploitation."""
    try:
        target = _validate_target(target)
    except ScopeError as exc:
        return f"{target} → outside the authorization scope, listing refused ({exc})"
    return _run(["smbclient", "-L", f"//{target}", "-N"], timeout=60)


# --------------------------------------------------------------------------- #
# Structured reporting of findings (bound to a world model)
# --------------------------------------------------------------------------- #
def make_report_finding_tool(world: WorldModel):
    """Build the `report_finding` tool bound to a given world model.

    PRIMARY (structured) channel through which an executing agent reports what
    it finds. The raw output is kept in `world.evidence` regardless (safety net
    + report material, see design R1).
    """

    @tool
    def report_finding(kind: str, host: str, detail: str = "", service: str = "",
                        port: int = 0, principal: str = "", secret: str = "",
                        cred_kind: str = "", loot: str = "",
                        session_channel: str = "", session_handle: str = "",
                        vector_kind: str = "", path: str = "", param: str = "",
                        method: str = "GET") -> str:
        """Record a STRUCTURED finding in the world model.

        kind ∈ service | credential | session | loot | note | suspect_host | vector. `host` =
        the IP concerned (classified in/out of scope by the model). The other
        fields depend on the kind.

        suspect_host: an in-scope IP you have reason to believe is alive although it
        did not answer the discovery sweep (e.g. nmap "Host seems down ... try -Pn",
        the IP cited in retrieved data); give the reason in `detail`. The orchestrator
        port-scans it without discovery (like nmap -Pn) at the end of the cycle.

        vector: a concrete locus of a service (host/port/`service` + relative `path`,
        single `param`, `method`, `vector_kind`); never put a host in `path`."""
        world.add_evidence({
            "kind": kind, "host": host, "service": service, "port": port,
            "principal": principal, "detail": detail,
        })
        # Audit trace: STRUCTURAL fields only. Never the secret, nor the loot
        # content, nor the raw detail (they may carry target data).
        _audit("FINDING", f"{kind} host={host or '-'} port={port} service={service or '-'}"
               + (f" principal={principal}" if principal else ""))
        if host:
            world.add_host(host)  # sets in_scope via the model's scope
        if kind == "service":
            try:
                p = int(port or 0)
            except (TypeError, ValueError):
                p = 0
            world.add_service(host, p, name=service)
        elif kind == "credential":
            world.add_credential(Credential(
                kind=cred_kind or "password", principal=principal,
                secret=secret, source="agent"))
        elif kind == "session":
            world.add_session(Session(
                host=host, channel=session_channel, handle=session_handle))
        elif kind == "loot":
            world.add_loot({"host": host, "detail": detail, "loot": loot})
        elif kind == "vector":
            reason = vector_rejection_reason(path, param, method)
            if reason is not None:
                return f"rejected: {reason}"
            try:
                p = int(port or 0)
            except (TypeError, ValueError):
                p = 0
            if world.add_vector(host, p, service, vector_kind, path, param, method) is None:
                return "rejected: unknown host/service/port or invalid vector"
        # kind == "note": the raw trace in evidence is enough
        return f"Finding '{kind}' recorded for {host or '(no host)'}."

    return report_finding


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #
MANDATORY_TOOLS = [log_audit_event, scope_check]

TOOL_CATALOG = {
    "network": [nmap_scan, tcp_port_check],
    "web": [http_fingerprint, http_get, http_get_listing, http_crawl],
    "ad": [smb_port_probe, smb_list_shares],
}
