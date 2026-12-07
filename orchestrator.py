import ipaddress
import os
import sys
import re
import shutil
import socket
import ssl
import struct
import threading
import offense.executor
import offense.guardrails
import offense.netns
import offense.catalog_author
import offense.toolinstall
import offense.tool_allowlist
try:
    import resource
except ImportError:  # Windows
    resource = None
from typing import TypedDict, List, Dict, Any, Literal
from dotenv import load_dotenv
from langchain_anthropic import ChatAnthropic
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import interrupt, Command

from scope import load_scope, set_active_scope, ScopeError, _audit as _audit_event
from state.world_model import WorldModel, Credential, Session, Vector, inputs_fingerprint
from state import mission_io
from catalog import load_catalog, techniques_for, technique_by_id

load_dotenv()

# --- Verbose mode (diagnostics) --------------------------------------------- #
# Enabled through the PIRATECREW_VERBOSE environment variable (1/true/on/oui),
# or on the fly with the "verbose" command of the interactive prompt. Prints
# diagnostic lines to the console only (never to audit.log):
# enumerated hosts, probed ports, open ports/services, planned tasks —
# enough to understand a cycle that plans "0 tasks".
_VERBOSE = os.getenv("PIRATECREW_VERBOSE", "").strip().lower() in ("1", "true", "yes", "on", "oui")


def set_verbose(on: bool) -> None:
    """Enable/disable the process-wide verbose (diagnostic) mode."""
    global _VERBOSE
    _VERBOSE = bool(on)


def is_verbose() -> bool:
    """Current state of verbose mode."""
    return _VERBOSE


# --- Depth caps (configurable via env, PIRATECREW_* style) ------------------ #
def _env_int(name: str, default: int) -> int:
    """Positive int from env var `name`, else `default` (absent / empty /
    non-integer / < 1). Never raises."""
    try:
        value = int(os.getenv(name, "").strip())
    except (TypeError, ValueError):
        return default
    return value if value >= 1 else default


def _default_max_cycles() -> int:
    """Default mission cycle cap (PIRATECREW_MAX_CYCLES, default 10)."""
    return _env_int("PIRATECREW_MAX_CYCLES", 10)


def _author_tries() -> int:
    """How many times the LLM author may be invoked per service in a mission
    (PIRATECREW_AUTHOR_TRIES, default 3)."""
    return _env_int("PIRATECREW_AUTHOR_TRIES", 3)


# --- Propose-only mode ------------------------------------------------------ #
# Enabled through PIRATECREW_PROPOSE_ONLY (1/true/on/oui): techniques
# authored by the LLM are proposed/persisted but NEVER executed.
_PROPOSE_ONLY = os.getenv("PIRATECREW_PROPOSE_ONLY", "").strip().lower() in ("1", "true", "yes", "on", "oui")


def set_propose_only(on: bool) -> None:
    """Enable/disable the process-wide propose-only mode."""
    global _PROPOSE_ONLY
    _PROPOSE_ONLY = bool(on)


def is_propose_only() -> bool:
    """Current state of propose-only mode."""
    return _PROPOSE_ONLY


# Install-on-approval gate: when a mission would finish only because an installable
# tool is missing, pause and ask the operator (per package). OFF by default; the
# REPL enables it only in an interactive session (stdin is a TTY), so direct
# invokes (tests, CI, cron) keep the classic flag-and-finish behaviour.
_INSTALL_GATE = False


def set_install_gate(on: bool) -> None:
    """Enable/disable the process-wide install-on-approval gate."""
    global _INSTALL_GATE
    _INSTALL_GATE = bool(on)


def is_install_gate() -> bool:
    """Current state of the install-on-approval gate."""
    return _INSTALL_GATE


def _vprint(msg: str) -> None:
    """Print a diagnostic line ONLY if verbose mode is on."""
    if _VERBOSE:
        print(f"[VERBOSE] {msg}")


# Catalog loaded once (lightweight YAML read, builtin + operator).
_CATALOG = load_catalog()
# Per-mission overlay (keyed by thread_id): techniques authored by the LLM, isolated
# between missions of the same process (the REPL chains several of them).
_MISSION_CATALOG: Dict[str, list] = {}


def _effective_catalog(thread_id: str) -> list:
    """Base catalog + the LLM techniques specific to this mission."""
    return _CATALOG + _MISSION_CATALOG.get(thread_id, [])

# --- MISSION REGISTRY ------------------------------------------------------- #
# The WorldModel is held BY REFERENCE here, indexed by thread_id, and NOT
# serialized in the LangGraph state: an executing agent invoked inside a node
# cannot cleanly mutate the parent state, so the mission object is shared
# through this registry (see design §6.2). The LangGraph state only carries a handle.
_MISSIONS: Dict[str, WorldModel] = {}


def start_mission(thread_id: str, scope) -> WorldModel:
    """Create a mission's world model, or return the one already associated with
    thread_id in this process (in-memory registry). Project 1: one mission per
    run (unique mission_id) — there is NO automatic resume between
    runs. The freshly loaded scope is re-applied in every case."""
    world = _MISSIONS.get(thread_id)
    if world is None:
        world = WorldModel(scope=scope)
        _MISSIONS[thread_id] = world
    else:
        world.scope = scope
    return world


def get_world(thread_id: str) -> WorldModel:
    """Return the active world model. Raises if no mission has been started."""
    world = _MISSIONS.get(thread_id)
    if world is None:
        raise RuntimeError(
            f"No active mission for thread_id={thread_id!r}: call start_mission first.")
    return world


def _pending_sessions(world: WorldModel) -> List[Session]:
    """Live sessions obtained but not yet authorized by the operator (gate)."""
    return [s for s in world.sessions if s.alive and not s.authorized]


def resume_with_authorization(prev_thread_id: str, host: str, target: str) -> str | None:
    """Authorize the sessions of `host` in the world of `prev_thread_id` and prepare
    the resume: a new thread_id points to the SAME WorldModel object (registry, ledger
    and authorized session kept). Returns the new thread_id, or None if there is
    nothing to authorize. The LangGraph invoke is done by the caller (REPL)."""
    world = _MISSIONS.get(prev_thread_id)
    if world is None:
        return None
    if authorize_sessions(world, host) == 0:
        return None
    new_id = mission_io.new_mission_id(target or "scope")
    _MISSIONS[new_id] = world
    # The LLM technique overlay follows the world: without it, the technique the
    # operator just authorized would no longer be plannable (the author does not
    # rewrite it, it is already in the mission evidence).
    if prev_thread_id in _MISSION_CATALOG:
        _MISSION_CATALOG[new_id] = _MISSION_CATALOG[prev_thread_id]
    return new_id


def _enter_mission_workdir(mission_id: str) -> None:
    """Create the per-mission writable scratch dir (0700) and arm it as the ambient work dir the
    netns helper mounts for this mission's commands (D1). P8: if it cannot be created, the ambient
    stays None — the repository is then fully read-only and the mission still runs (never fatal)."""
    try:
        wd = mission_io.work_dir(mission_id)
        wd.mkdir(parents=True, exist_ok=True)
        os.chmod(wd, 0o700)
        # Arm the BARE id: the helper rebuilds <repo>/missions/<id>/work from its own PROT and
        # this validated id. A full path would be refused (not a bare name).
        offense.netns.set_mission_workdir(mission_id)
    except OSError as exc:
        # F4: tell the operator, or a mission runs with a fully read-only repo and no clue why
        # its tools cannot write their output.
        print(f"[MISSION] warning: scratch dir unavailable ({exc}); the repository stays fully "
              "read-only for this mission's commands.")
        offense.netns.set_mission_workdir(None)


def _last_mission_after(prev: tuple, mission_id: str, target: str) -> tuple:
    """(id, target) of the last MISSION after a REPL turn. A turn with no mission
    world (question, RAG, code analysis) does not replace the previous one:
    "authorize" and "sessions" must keep targeting its pending sessions."""
    return (mission_id, target) if mission_id in _MISSIONS else prev


# Pending RAG promotion: candidate texts from the last mission, written to
# the shared RAG ONLY on the operator's order ("promote" command).
_PENDING_PROMOTION: List[dict] = []


def queue_promotion(thread_id: str) -> List[str]:
    """Prepare the RAG promotion of the mission's LLM techniques WITHOUT writing anything.

    Returns the texts that would be stored, for operator review;
    `promote_pending` then writes them. The automatic filter (secrets, principals,
    host names known to the WorldModel, IPs, high-entropy tokens) is only a
    pre-screen: it does not recognize every piece of target data, hence the explicit approval."""
    world = _MISSIONS.get(thread_id)
    forbidden: List[str] = []
    if world is not None:
        for c in world.credentials:
            forbidden += [v for v in (c.secret, c.principal) if v]
        for h in world.hosts.values():
            if h.hostname:
                name = h.hostname.rstrip(".")
                forbidden += [name, name.split(".", 1)[0], name.split(".", 1)[-1]]
    _PENDING_PROMOTION[:] = offense.catalog_author.rag_candidates(
        _MISSION_CATALOG.get(thread_id, []), forbidden)
    return [c["text"] for c in _PENDING_PROMOTION]


def promote_pending(store=None) -> int:
    """Write the pending candidates to the RAG (operator's order) and empty the
    queue. Returns the number written; if the store fails, the queue is kept."""
    written = offense.catalog_author.store_candidates(list(_PENDING_PROMOTION), store=store)
    _PENDING_PROMOTION.clear()
    return written


# --- 1. GLOBAL MISSION & REQUEST STATE -------------------------------------- #
class MissionState(TypedDict, total=False):
    question: str
    target: str
    goal: str
    thread_id: str
    cycle: int
    max_cycles: int
    finished: bool
    recon_results: str
    discovered_services: List[str]
    rag_context: str
    planned: List[Dict[str, Any]]
    execution_reports: List[Dict[str, Any]]
    final_response: str
    mission_success: bool
    netns_missing: bool  # network perimeter absent this cycle: operator/llm path not executable
    resume: bool         # resume after "authorize": direct mission, no LLM routing
    pending_installs: List[str]  # validated packages awaiting operator install this cycle
    pending_authorizations: List[str]  # present binaries awaiting operator allowlist approval (A3)


llm = ChatAnthropic(model="claude-sonnet-4-6")


def _author_model_name() -> str:
    """Model of the LLM technique author, configurable through the
    `PIRATECREW_AUTHOR_MODEL` env var (default: the orchestrator's shared model).

    Lets the author be driven independently from the router/decider (`llm`
    above) — e.g. a more capable model to write techniques —
    without touching the rest of the orchestrator.
    """
    return os.getenv("PIRATECREW_AUTHOR_MODEL", "claude-sonnet-4-6")


# Instance dedicated to the author: reads the env at import time (the REPL/CLI sets
# the env before launch). By default, same model as `llm`.
author_llm = ChatAnthropic(model=_author_model_name())

# Service detection from the (free-text) output of a recon agent.
KNOWN_SERVICES = ["https", "http", "smb", "netbios", "ldap", "ftp", "ssh",
                  "rdp", "mysql", "smtp", "dns", "winrm"]
PORT_TO_SERVICE = {
    "21": "ftp", "22": "ssh", "25": "smtp", "53": "dns", "80": "http",
    "139": "netbios", "143": "smtp", "443": "https", "445": "smb",
    "3306": "mysql", "3389": "rdp", "5985": "winrm", "8080": "http",
}
# Ports probed by default during reconnaissance (single source).
DEFAULT_RECON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
                       1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8000,
                       8080, 8443, 8888, 9000, 9090]
_HOSTPORT_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}:(\d{1,5})\b")
_PORTWORD_RE = re.compile(r"\bports?\s+(\d{1,5})\b", re.IGNORECASE)


_REQUEST_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def target_from_request(text: str) -> str:
    """Target of a REPL request: its first IPv4, otherwise "" — the whole scope.
    No implicit default host (formerly 127.0.0.1)."""
    m = _REQUEST_IP_RE.search(text or "")
    return m.group(0) if m else ""


def requested_ports(text: str) -> list[int]:
    """Ports explicitly named in a request (`ip:port`, `port N`).
    Bounded to 1..65535, deduplicated, sorted."""
    found = set()
    for rx in (_HOSTPORT_RE, _PORTWORD_RE):
        for m in rx.finditer(text or ""):
            n = int(m.group(1))
            if 1 <= n <= 65535:
                found.add(n)
    return sorted(found)


# Intent to sweep the FULL RANGE (1-65535). Includes French phrasings on purpose
# (user requests may be written in French).
_FULL_SCAN_RE = re.compile(
    r"(tous?\s+les?\s+ports|all\s+ports|full[-\s]?port|scan\s+complet|"
    r"balayage\s+complet|plage\s+compl[eè]te|-p-|1-65535)",
    re.IGNORECASE,
)


def wants_full_scan(text: str) -> bool:
    """True if the request asks for a sweep of the FULL range 1-65535
    ("tous les ports", "scan complet", "all ports", "-p-")."""
    return bool(_FULL_SCAN_RE.search(text or ""))


# Tool domain to deploy depending on the discovered service.
SERVICE_DOMAIN = {
    "http": "web", "https": "web",
    "smb": "ad", "netbios": "ad", "ldap": "ad",
}

# Python tools that are always present (no external binary). Any technique whose
# `tool` is NOT here is considered to depend on an external binary,
# checked through shutil.which (see technique_available / "missing tool" escalation).
PYTHON_TOOLS = {
    "tcp_port_check", "http_fingerprint", "http_get", "http_get_listing", "http_crawl", "smb_port_probe",
    "scope_check", "log_audit_event", "report_finding",
}


def technique_available(tech) -> bool:
    """True if the technique can run here: built-in Python tool, no tool
    required, or external binary present in the PATH. Deterministic (no LLM)."""
    tool = (getattr(tech, "tool", "") or "").strip()
    if not tool or tool in PYTHON_TOOLS:
        return True
    return shutil.which(tool) is not None


def _split_principal(principal: str) -> tuple:
    """Split a principal into (domain, user): `CORP\\user`,
    `user@corp.local` or `user` (empty domain)."""
    if "\\" in principal:
        domain, _, user = principal.partition("\\")
        return domain, user
    if "@" in principal:
        user, _, domain = principal.partition("@")
        return domain, user
    return "", principal


def _render_subs(host: str, port: int = 0, creds: list | None = None,
                 context: dict | None = None) -> Dict[str, Any]:
    """Substitutions AVAILABLE for a template: {target}/{port}, then
    {user}/{domain}/{hash}/{password}/{secret} if `creds`, and {share} if `context`.
    A template with a field that is not listed here cannot be filled."""
    subs: Dict[str, Any] = {"target": host, "port": port}
    if creds:
        domain, user = _split_principal(creds[0].principal)
        subs.update(user=user, domain=domain, hash=creds[0].secret,
                    password=creds[0].secret, secret=creds[0].secret)
    if context and "share" in context:
        subs["share"] = context["share"]
    if context:
        # Vector (relative path + single parameter): never a host, the host stays {target}.
        for key in ("path", "param", "method"):
            if key in context:
                subs[key] = context[key]
    return subs


def _template_fields(template: str) -> list[str]:
    """Named fields referenced by a template (`{user}`, `{share}`, …)."""
    import string
    return [fn for _, fn, _, _ in string.Formatter().parse(template or "") if fn]


def _bare_fields_only(template: str, allowed_keys) -> tuple[bool, str]:
    """(ok, reason) for an AGENT-supplied command. Every str.format replacement field
    must be a BARE placeholder name present in `allowed_keys`: the index ({x[0]}),
    attribute ({x.y}), conversion ({x!r}) and format-spec ({x:.4}) forms are refused,
    because they would let the agent emit a FRAGMENT of a secret that _redact
    (whole-secret / high-entropy only) cannot mask. Never raises."""
    import string
    try:
        parsed = list(string.Formatter().parse(template or ""))
    except Exception:
        return (False, "malformed command template")
    for _lit, field, spec, conv in parsed:
        if field is None:
            continue
        if conv or spec or not field.isidentifier():
            return (False, "each placeholder must be a bare name such as {target}; "
                           "indexing, attributes, conversions and format specs are refused")
        if field not in allowed_keys:
            return (False, "unknown placeholder {" + field + "}; available: "
                    + " ".join("{" + k + "}" for k in sorted(allowed_keys)))
    return (True, "")


def _render_template(template: str, host: str, port: int = 0,
                     creds: list | None = None, context: dict | None = None) -> str:
    """Render a template with the available substitutions (_render_subs). An
    unknown placeholder returns the raw template without raising (Project 1
    contract kept; the execution path, for its part, refuses an unfillable
    field upstream instead of running the raw template, see node_execute)."""
    if not template:
        return ""
    try:
        return template.format(**_render_subs(host, port, creds, context))
    except (KeyError, IndexError, ValueError):
        return template


# Markers that DISQUALIFY an "open" line (port tested but not open). The French
# entries ("aucun", "fermé", "ferme") match French-language tool output: keep them.
_NEG_MARKERS = ("closed", "filtered", "none open", "no open", "0 open",
                "not open", "aucun", "fermé", "ferme")
_PORT_TOKEN_RE = re.compile(r"\d+")


def _parse_services(text: str) -> List[str]:
    """OPEN services extracted from the free-form output of a recon agent.

    Best-effort fallback (the primary channel remains report_finding). Only keeps
    lines reporting "open" with no negation marker, and matches ports
    by TOKEN rather than substring: "built 2021", "255.255.255.0" or
    "… — none open" no longer create a phantom service.
    """
    found = set()
    for raw_line in (text or "").splitlines():
        low = raw_line.lower()
        if "open" not in low or any(m in low for m in _NEG_MARKERS):
            continue
        tokens = set(_PORT_TOKEN_RE.findall(low))
        for port, svc in PORT_TO_SERVICE.items():
            if port in tokens:
                found.add(svc)
        for svc in KNOWN_SERVICES:
            if svc in low:
                found.add(svc)
    if "https" in found:
        found.add("http")
    return sorted(found)


# --- 2. MASTER SUPERVISOR (the Router) -------------------------------------- #
def master_supervisor(state: MissionState) -> Literal["delegate_pirate", "delegate_analyst", "autonomous_mission", "general_response"]:
    if state.get("resume"):
        # Resume after "authorize": the authorization is already consumed, the mission
        # restarts without depending on an LLM classification that could send it elsewhere.
        print("\n[MASTER] Resuming after authorization: autonomous mission.")
        return "autonomous_mission"
    print("\n[MASTER] The orchestrator is analyzing the request...")
    question = state.get("question", "")

    prompt = f"""You are the master orchestrator of the PirateCrew cybersecurity platform.
Analyze the user's request and pick the strategy among these four exact options:
- "delegate_pirate": if the request concerns theory, courses, Active Directory protocols, methodologies or tactical documentation (RAG).
- "delegate_analyst": if the request contains source code, a script (Python, Bash, PowerShell), an exploit PoC or asks for a code analysis.
- "autonomous_mission": if the request asks to run a full scan, find vulnerabilities, audit or exploit a specific target/IP on the network, or to run on the whole authorized scope (scope / perimeter, even with no IP given).
- "general_response": if it is a general question, a greeting or administration with no direct technical link.

Answer with only one of these four exact words: "delegate_pirate", "delegate_analyst", "autonomous_mission" or "general_response".

Request: {question}
Choice:"""

    response = llm.invoke(prompt)
    decision = response.content.strip()

    if "autonomous_mission" in decision:
        print("[MASTER] Decision: launching an autonomous mission (Recon / Decide / Execute / Integrate)")
        return "autonomous_mission"
    elif "delegate_analyst" in decision:
        print("[MASTER] Decision: delegating to the code analysis sub-agent (AnalystAgent)")
        return "delegate_analyst"
    elif "delegate_pirate" in decision:
        print("[MASTER] Decision: delegating to the RAG sub-agent (PirateAgent)")
        return "delegate_pirate"
    else:
        print("[MASTER] Decision: handled directly by the orchestrator")
        return "general_response"


# --- 3. CLASSIC DELEGATION NODES -------------------------------------------- #
def node_delegate_to_pirate(state: MissionState):
    # Lazy import: loads the RAG (embedding model) only if used.
    from agents.pirate_agent import pirate_graph_direct
    result = pirate_graph_direct.invoke({"question": state["question"]})
    return {"final_response": result.get("generation", "RAG error.")}


def node_delegate_to_analyst(state: MissionState):
    from agents.analyst_agent import analyst_graph
    result = analyst_graph.invoke({"question": state["question"]})
    return {"final_response": result.get("analysis", "Code analysis error.")}


def node_general_response(state: MissionState):
    prompt = f"You are PirateCrew, a cybersecurity assistant. Answer concisely: {state['question']}"
    resp = llm.invoke(prompt)
    return {"final_response": resp.content}


# --- Mission entry gate (fail-closed scope) --------------------------------- #
def enter_autonomous_mission(state: MissionState, config):
    """Load the scope (scope.txt), start the mission, display the scope.
    Fail-closed: scope.txt missing/empty ⇒ flat refusal, no recon launched."""
    thread_id = ((config or {}).get("configurable", {}).get("thread_id")
                 or state.get("thread_id") or "session_pirate_master")
    try:
        scope = load_scope("scope.txt")
    except ScopeError as exc:
        set_active_scope(None)  # fail-closed: no stale scope stays active after a refusal
        print(f"[SCOPE] Mission refused: {exc}")
        return {"finished": True,
                "final_response": "Mission refused: authorization scope (scope.txt) missing or empty."}
    set_active_scope(scope)
    start_mission(thread_id, scope)
    print(f"[SCOPE] Scope loaded: {len(scope.networks)} entry(ies). Mission {thread_id!r} started.")
    # Network perimeter (namespace + nftables): required by the deterministic
    # offensive path only. Its absence does not refuse the mission — reconnaissance
    # and the builtin tools remain usable — but we say so upfront.
    try:
        offense.netns.verify(scope)
        print(f"[NETNS] Network perimeter active ({offense.netns.NS_NAME}).")
        warning = offense.netns.loopback_warning(scope)
        if warning:
            print(warning)
    except offense.netns.NetnsError as exc:
        print(f"[NETNS] Offensive path disabled: {exc}")
    return {"thread_id": thread_id, "cycle": 0, "max_cycles": state.get("max_cycles", _default_max_cycles()),
            "finished": False}


def route_after_enter(state: MissionState) -> Literal["recon", "finish"]:
    return "finish" if state.get("finished") else "recon"


# --- 4. MISSION HELPERS (pure, testable without an LLM) --------------------- #
def _requires_satisfied(world: WorldModel, host: str, service: str, requires: set,
                        port: int = 0) -> bool:
    """True if the world model satisfies a technique's prerequisites."""
    for req in requires:
        if req == "vector" and not world.vectors_for(host, service, port):
            return False
        if req == "credential" and not world.creds_applicable(service):
            return False
        if req == "session" and not any(
                s.host == host and s.alive and s.authorized for s in world.sessions):
            return False
    return True


def authorize_sessions(world: WorldModel, host: str) -> int:
    """Authorize the live sessions of `host` that are not yet authorized;
    returns the number of sessions changed."""
    n = 0
    for s in world.sessions:
        if s.host == host and s.alive and not s.authorized:
            s.authorized = True
            n += 1
    return n


def _task_inputs_fp(world: WorldModel, service: str, requires: set,
                    vector: Vector | None = None) -> str:
    """Fingerprint of the inputs used for a technique (e.g. the chosen cred).
    Lets the ledger tell an attempt without a cred from an attempt with one."""
    if "vector" in requires and vector is not None:
        return inputs_fingerprint({"vector": f"{vector.path}|{vector.param}|{vector.method}"})
    if "credential" in requires:
        creds = world.creds_applicable(service)
        if creds:
            # Fingerprint over ALL applicable creds (sorted): a new cred
            # changes the fingerprint and re-opens the technique (R2), whereas creds[0]
            # alone froze it on the first cred forever.
            ids = sorted(f"{c.principal}:{c.secret}" for c in creds)
            return inputs_fingerprint({"cred": ",".join(ids)})
    return ""


def plan_tasks(world: WorldModel, catalog: list) -> List[Dict[str, Any]]:
    """For each (in-scope host, service), the techniques whose prerequisites
    are satisfied and that have not already been tried with the same inputs."""
    tasks: List[Dict[str, Any]] = []
    for host in world.in_scope_hosts():
        for svc in host.services:
            service = svc.name
            if not service:
                continue
            for tech in techniques_for(catalog, service):
                if not _requires_satisfied(world, host.ip, service, tech.requires,
                                           port=svc.port):
                    continue
                if "vector" in tech.requires:
                    # One task per vector, on the vector's own port (never across ports).
                    for v in world.vectors_for(host.ip, service, svc.port):
                        vfp = _task_inputs_fp(world, service, tech.requires, v)
                        if world.is_tried(host.ip, service, tech.id, vfp, port=v.port):
                            continue
                        tasks.append({
                            "host": host.ip,
                            "service": service,
                            "technique_id": tech.id,
                            "domain": tech.domain,
                            "inputs_fp": vfp,
                            "port": v.port,
                            "context": {"path": v.path, "param": v.param,
                                        "method": v.method},
                        })
                    continue
                fp = _task_inputs_fp(world, service, tech.requires)
                if world.is_tried(host.ip, service, tech.id, fp, port=svc.port):
                    continue
                tasks.append({
                    "host": host.ip,
                    "service": service,
                    "technique_id": tech.id,
                    "domain": tech.domain,
                    "inputs_fp": fp,
                    "port": svc.port,
                })
    return tasks


# Best-effort patterns for catching findings in raw text (R1).
_CRED_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9._\\-]{1,63}):([^\s:/]{3,64})(?:\b|(?<=\W)(?=\s|$))")
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
# Explicit credential cue: a 'word:value' is only kept on a line that carries
# one, otherwise "Server:nginx" / "Host:10.0.0.1" fabricate false secrets that
# would wrongly unlock techniques with requires={credential}. The French cues
# (mot de passe, mdp, identifiant...) match French-language target data: keep them.
_CRED_CUE_RE = re.compile(
    r"\b(cred|creds|credential|credentials|password|passwd|pwd|login|logon|secret|hash|ntlm|kerb"
    r"|mot de passe|mot_de_passe|mdp|identifiant|identifiants)\b",
    re.IGNORECASE,
)
# "key = value" / "key: value" form (ini, .env, YAML, JSON): a password is only
# kept if it has a user identifier within _KV_WINDOW lines at most. The French key
# names (utilisateur, mot_de_passe...) match French-language target data: keep them.
_KV_RE = re.compile(r"""^\s*["']?([A-Za-z][\w.\-]{0,63})["']?\s*[=:]\s*(.*?)\s*$""")
_KV_WINDOW = 3
_KV_USER_KEYS = {"user", "username", "user_name", "login", "utilisateur", "identifiant",
                 "account", "compte"}
_KV_USER_SUFFIXES = ("_user", "_username", "_login", "_utilisateur")
_KV_PASS_KEYS = {"password", "passwd", "pass", "pwd", "mot_de_passe", "motdepasse", "mdp",
                 "secret"}
_KV_PASS_SUFFIXES = ("_password", "_passwd", "_pass", "_pwd", "_mdp", "_mot_de_passe")
_KV_USER_VALUE = re.compile(r"[A-Za-z0-9][\w.@\\\-]{0,63}")
# Header/label names to NEVER mistake for a credential principal.
# The cue window (cue + 2 lines) can sweep over a compact "Server:nginx" /
# "Host:10.0.0.1": that is structured prose, not identifiers.
_NON_CRED_PRINCIPALS = {
    "server", "host", "date", "connection", "content", "content-type",
    "content-length", "content-encoding", "transfer-encoding", "location",
    "etag", "vary", "cache-control", "set-cookie", "cookie", "x-powered-by",
    "x-frame-options", "last-modified", "accept-ranges", "keep-alive",
    "www-authenticate", "user-agent", "referer", "via", "upgrade", "allow",
    "pragma", "expires", "strict-transport-security",
    # Key names: "password:hunter2" does not have "password" as its identifier.
    "password", "passwd", "pass", "pwd", "secret", "mot_de_passe", "mdp",
    "user", "username", "login", "utilisateur", "identifiant",
}
# Connection-string scheme prefixes: "ssl:host:port" (Perforce P4PORT), "tcp:host",
# "ssh:host"… look like "user:value" to _CRED_RE but are NOT credentials.
_CRED_SCHEME_PREFIXES = frozenset({
    "ssl", "tls", "tcp", "udp", "http", "https", "ftp", "ftps", "ssh", "smb", "cifs",
    "ldap", "ldaps", "rdp", "vnc", "redis", "mysql", "mssql", "postgres", "postgresql",
    "mongodb", "amqp", "ws", "wss", "file", "git", "svn", "p4",
})


def _kv_clean(value: str) -> str:
    """Raw value of a "key = value" line: trailing comma and quotes removed."""
    v = value.rstrip(",;").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return v


def _kv_is_secret(value: str) -> bool:
    """True if `value` looks like a real secret, not a template/mask/empty value."""
    if not 3 <= len(value) <= 128 or any(c.isspace() for c in value):
        return False
    if value.startswith(("$", "{", "<", "%")) or set(value) <= {"*", "x", "X"}:
        return False
    return value.lower() not in {"none", "null", "nil", "undefined", "true", "false"}


def _kv_credentials(lines: List[str]) -> List[tuple]:
    """(identifier, secret) pairs from "key = value" lines: each password
    is paired with the closest identifier within _KV_WINDOW lines at most. Pure."""
    users, secrets = [], []
    for i, line in enumerate(lines):
        m = _KV_RE.match(line)
        if not m:
            continue
        key = m.group(1).lower().replace("-", "_").replace(".", "_")
        value = _kv_clean(m.group(2))
        if key in _KV_PASS_KEYS or key.endswith(_KV_PASS_SUFFIXES):
            if _kv_is_secret(value):
                secrets.append((i, value))
        elif key in _KV_USER_KEYS or key.endswith(_KV_USER_SUFFIXES):
            if _KV_USER_VALUE.fullmatch(value):
                users.append((i, value))
    out = []
    for i, secret in secrets:
        near = [(abs(j - i), user) for j, user in users if abs(j - i) <= _KV_WINDOW]
        if near:
            out.append((min(near)[1], secret))
    return out


def reconcile_evidence(world: WorldModel, raw_text: str) -> int:
    """Back-stop (R1): spot obvious credentials (principal:secret) and hosts
    (IPv4) in raw output and add them to the model if they are
    new. Returns the number of items added. Never raises."""
    text = raw_text or ""
    added = 0
    # Credentials: only from a LINE carrying an explicit credential cue
    # (anti-fabrication from harmless "word:value" prose).
    # Window anchored on the cue: the cue line + the next 2 (real files
    # often separate "Cred for DC :" from the value).
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if not _CRED_CUE_RE.search(line):
            continue
        for window_line in lines[i:i + 3]:
            for m in _CRED_RE.finditer(window_line):
                principal, secret = m.group(1), m.group(2)
                if principal.lower() in _NON_CRED_PRINCIPALS or principal.lower() in _CRED_SCHEME_PREFIXES:
                    continue
                if "{" in secret or "}" in secret or "{" in principal or "}" in principal:
                    continue  # unrendered template placeholder (e.g. ssl:{target}) — not a real credential
                before = len(world.credentials)
                world.add_credential(Credential(kind="password", principal=principal,
                                                secret=secret, source="evidence-reconcile"))
                if len(world.credentials) > before:
                    added += 1
    for principal, secret in _kv_credentials(lines):
        before = len(world.credentials)
        world.add_credential(Credential(kind="password", principal=principal,
                                        secret=secret, source="evidence-reconcile"))
        if len(world.credentials) > before:
            added += 1
    for m in _IPV4_RE.finditer(text):
        ip = m.group(1)
        if ip not in world.hosts:
            world.add_host(ip)
            added += 1
    return added


def discover_services(world, hosts, ports, probe, fingerprint=None, log=None, workers=1) -> int:
    """probe(host,port)->bool tests whether a port is open. For each open port,
    registers a service through world.add_service. Service name: PORT_TO_SERVICE.get(str(port))
    if known; otherwise fingerprint(host,port)->str|None if provided (e.g. 'http' for a
    web service on an unusual port); otherwise ''. Returns the number of open ports registered.

    `log` (optional): callable(str) called for EACH open port (verbose diagnostics).
    `workers`>1: probes the (host,port) pairs IN PARALLEL (threads, I/O-bound); service
    registration stays SEQUENTIAL and deterministic (WorldModel is not thread-safe)."""
    targets = [(host, port) for host in hosts for port in ports]
    if workers and workers > 1 and len(targets) > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=workers) as pool:
            flags = list(pool.map(lambda t: probe(t[0], t[1]), targets))  # map preserves order
        open_targets = [t for t, ok in zip(targets, flags) if ok]
    else:
        open_targets = [(host, port) for (host, port) in targets if probe(host, port)]
    count = 0
    for host, port in open_targets:
        name = PORT_TO_SERVICE.get(str(port))
        if not name and fingerprint is not None:
            name = fingerprint(host, port)
        world.add_service(host, port, name=name or "")
        if log:
            log(f"{host}:{port} open → service '{name or '?'}'")
        count += 1
    return count


def autonomous_discovery(world, hosts, default_ports, probe, fingerprint=None, log=None,
                         default_workers=64, full_workers=256) -> int:
    """Self-escalating discovery: sweep of `default_ports`, then, for each host left
    WITHOUT a service, sweep of the full range 1-65535 (heavier, more workers).
    No escalation if `default_ports` already covers the whole range (nothing more to probe).
    Returns the total number of open ports registered."""
    n1 = discover_services(world, hosts, default_ports, probe, fingerprint, log,
                           workers=default_workers)
    empty = [h for h in hosts if h not in world.hosts or not world.hosts[h].services]
    if empty and len(default_ports) < 65535:
        n2 = discover_services(world, empty, list(range(1, 65536)), probe, fingerprint, log,
                               workers=full_workers)
    else:
        n2 = 0
    return n1 + n2


def _port_open(host: str, port: int, timeout: float = 3) -> bool:
    """Real TCP probe: true if the connection succeeds."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# Host discovery ("sweep") before the port scan, in two passes: (1) ICMP, TCP on a wide
# port list and UDP requests, all in parallel (a TCP refusal = RST also proves the host
# exists); (2) nmap raw-packet discovery on the hosts still silent. Only live hosts are
# port-scanned, so the full-range escalation never runs on the empty addresses of a large
# scope. Limit: a host silent to every technique is missed — unless the operator names it
# as the target (or uses -Pn).
def _host_answers(host: str, port: int, timeout: float = 1.0) -> bool:
    """True if the host answers on this TCP port: connected (open) or refused (closed)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


# Multi-technique discovery probes: wider TCP port list, ICMP echo, and UDP requests that
# elicit a reply (or an ICMP port-unreachable, which also proves the host is up).
DISCOVERY_TCP_PORTS = [21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 113, 135, 139, 143, 389,
                       443, 445, 465, 587, 993, 995, 1723, 3306, 3389, 5900, 5985, 8000,
                       8080, 8443, 8888]


def _ike_sa_init() -> bytes:
    """IKEv2 IKE_SA_INIT: AES-CBC-256 / HMAC-SHA2-256 / DH group 14, 256-byte KE, 32-byte nonce."""
    def transform(last, ttype, tid, attr=b""):
        return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attr), ttype, 0, tid) + attr
    transforms = (transform(False, 1, 12, struct.pack("!HH", 0x800E, 256))   # ENCR AES-CBC, 256-bit
                  + transform(False, 3, 12)                                  # INTEG HMAC-SHA2-256-128
                  + transform(False, 2, 5)                                   # PRF HMAC-SHA2-256
                  + transform(True, 4, 14))                                  # DH group 14
    proposal = struct.pack("!BBHBBBB", 0, 0, 8 + len(transforms), 1, 1, 0, 4) + transforms
    sa = struct.pack("!BBH", 34, 0, 4 + len(proposal)) + proposal
    ke = struct.pack("!BBHHH", 40, 0, 8 + 256, 14, 0) + bytes(range(256))
    nonce = struct.pack("!BBH", 0, 0, 4 + 32) + bytes(range(32, 64))
    body = sa + ke + nonce
    header = (b"\x01\x02\x03\x04\x05\x06\x07\x08" + b"\x00" * 8
              + struct.pack("!BBBBII", 33, 0x20, 34, 0x08, 0, 28 + len(body)))
    return header + body


def _snmp_get_sysdescr() -> bytes:
    """SNMPv2c GetRequest for sysDescr.0, community "public"."""
    varbind = b"\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"
    pdu_body = b"\x02\x04\x00\x00\x00\x01" + b"\x02\x01\x00" + b"\x02\x01\x00" + b"\x30" + bytes([len(varbind)]) + varbind
    body = b"\x02\x01\x01" + b"\x04\x06public" + b"\xa0" + bytes([len(pdu_body)]) + pdu_body
    return b"\x30" + bytes([len(body)]) + body


_DNS_ROOT_NS = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x00\x00\x02\x00\x01"
_NTP_CLIENT = b"\x1b" + b"\x00" * 47
_NBSTAT = (b"\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x20" + b"CK" + b"A" * 30
           + b"\x00\x00\x21\x00\x01")

UDP_DISCOVERY_PROBES = [
    (500, _ike_sa_init()),
    (4500, b"\x00\x00\x00\x00" + _ike_sa_init()),      # NAT-T: non-ESP marker prefix
    (53, _DNS_ROOT_NS),
    (123, _NTP_CLIENT),
    (161, _snmp_get_sysdescr()),
    (137, _NBSTAT),
]


def _udp_answers(host: str, port: int, payload: bytes, timeout: float = 1.0) -> bool:
    """True if the host replies to the UDP datagram, or refuses it (ICMP port unreachable)."""
    family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            s.send(payload)
            s.recv(2048)
            return True
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


def _icmp_answers(host: str, timeout: float = 1.0) -> bool:
    """True if the host answers an ICMP echo request (unprivileged datagram ICMP socket)."""
    v6 = ipaddress.ip_address(host).version == 6
    family, proto = (socket.AF_INET6, socket.IPPROTO_ICMPV6) if v6 else (socket.AF_INET, socket.IPPROTO_ICMP)
    # type, code, checksum, id, seq: the kernel sets the id and the checksum
    echo = struct.pack("!BBHHH", 128 if v6 else 8, 0, 0, 0, 1) + b"piratecrew"
    try:
        with socket.socket(family, socket.SOCK_DGRAM, proto) as s:
            s.settimeout(timeout)
            s.connect((host, 0))
            s.send(echo)
            return s.recv(1024)[0] == (129 if v6 else 0)
    except OSError:
        return False


def _icmp_available() -> bool:
    """True if this process may open an unprivileged ICMP datagram socket."""
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP).close()
        return True
    except OSError:
        return False


def _discovery_workers() -> int:
    """Probe threads, bounded by the soft file-descriptor limit (one socket per probe)."""
    if resource is None:
        return 512
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    if soft == resource.RLIM_INFINITY:
        return 512
    return min(512, max(16, soft // 2))


def probe_live_hosts(hosts, tcp_ports, tcp, udp, icmp=None, udp_probes=None,
                     workers=None) -> dict[str, str]:
    """Pass 1 of host discovery: every (host, probe) pair in parallel. `tcp(host, port)`,
    `udp(host, port, payload)` and `icmp(host)` return True on an answer (`icmp=None`:
    ICMP off). Returns {host: technique} in the order of `hosts`, technique being "icmp",
    "tcp/<port>" or "udp/<port>"; the first answer sets it."""
    if udp_probes is None:
        udp_probes = UDP_DISCOVERY_PROBES
    probes = []
    for h in hosts:
        if icmp is not None:
            probes.append((h, "icmp", lambda h=h: icmp(h)))
        probes += [(h, f"tcp/{p}", lambda h=h, p=p: tcp(h, p)) for p in tcp_ports]
        probes += [(h, f"udp/{p}", lambda h=h, p=p, d=d: udp(h, p, d)) for p, d in udp_probes]
    if not probes:
        return {}
    found: dict[str, str] = {}
    lock = threading.Lock()

    def run(probe):
        host, technique, send = probe
        with lock:
            if host in found:
                return
        if send():
            with lock:
                found.setdefault(host, technique)

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(workers or _discovery_workers(), len(probes))) as pool:
        list(pool.map(run, probes))
    return {h: found[h] for h in hosts if h in found}


NMAP_DISCOVERY_TIMEOUT = 180
_NMAP_UP_LINE = re.compile(r"^Host: (\S+) .*Status: Up", re.MULTILINE)


def nmap_discovery_argv(hosts: list[str], tcp_ports: list[int]) -> list[str]:
    """argv of the pass-2 `nmap -sn` (raw probes, greppable output on stdout)."""
    return ["nmap", "-sn", "-n", "--privileged", "-T4", "--max-retries", "1",
            "-PE", "-PP", "-PM",
            "-PS" + ",".join(str(p) for p in tcp_ports), "-PA80,443",
            "-PU" + ",".join(str(p) for p, _ in UDP_DISCOVERY_PROBES),
            "-PY80", "-PO1,2,4,47,50", "-oG", "-", *hosts]


def parse_nmap_up(output: str, candidates: list[str]) -> set[str] | None:
    """Candidate hosts reported Up by `nmap -oG -`; None if the output is unreadable
    (no `# Nmap done` trailer: timeout or error). A scan with every host down is readable."""
    if "# Nmap done" not in output:
        return None
    wanted = set(candidates)
    return {m.group(1) for m in _NMAP_UP_LINE.finditer(output) if m.group(1) in wanted}


def _is_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def nmap_discover(hosts, tcp_ports, run=None, which=shutil.which) -> tuple[set[str], str | None]:
    """Pass 2 of host discovery: `nmap -sn` on the silent hosts, run inside the network
    perimeter. Returns (alive, reason the pass was skipped or None)."""
    targets = [h for h in hosts if _is_ipv4(h)]
    if not targets:
        return set(), "IPv6 only — the network perimeter is IPv4"
    if not which("nmap"):
        return set(), "nmap not installed"
    if run is None:
        run = offense.netns.run_isolated
    try:
        out = run(nmap_discovery_argv(targets, tcp_ports), timeout=NMAP_DISCOVERY_TIMEOUT)
    except offense.netns.NetnsError as exc:
        return set(), f"network perimeter unavailable ({exc})"
    except offense.netns.CommandTimeout:
        # C1: run_isolated raises CommandTimeout (NOT a NetnsError) on a deadline kill. A timed-out
        # discovery pass is a skip — the mission continues — never an exception that aborts node_recon.
        return set(), "nmap timed out"
    except offense.netns.CommandFailed:
        # C6/C9: run_isolated also raises CommandNotRunnable (binary not runnable, exit 126/127) and
        # CommandFailed (signal kill before the deadline) — siblings of CommandTimeout under the
        # shared base. Also a skip, never an exception that escapes node_recon.
        return set(), "nmap could not run"
    if "raw socket" in out or "requires root privileges" in out:
        return set(), "nmap could not open raw sockets"
    up = parse_nmap_up(out, targets)
    if up is None:
        return set(), "nmap output unreadable (timeout or error)"
    return up, None


def _tls_http_probe(host: str, port: int, timeout: float = 3.0) -> tuple[bool, bool]:
    """(tls, http): does the port complete a TLS handshake, and answer HTTP over it?"""
    try:
        raw = socket.create_connection((host, port), timeout)
    except OSError:
        return False, False
    with raw:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            tls = ctx.wrap_socket(raw, server_hostname=None)
        except OSError:                      # includes ssl.SSLError
            return False, False
        with tls:
            try:
                tls.sendall(b"GET / HTTP/1.0\r\n\r\n")
                return True, tls.recv(16).startswith(b"HTTP/")
            except OSError:
                return True, False


_SERVICE_ALIASES = {"ssl|http": "https", "ssl/http": "https", "https": "https",
                    "microsoft-ds": "smb", "ms-wbt-server": "rdp"}


def normalize_service_name(name: str) -> str:
    """Canonical lowercase service name; "" when nmap could not identify it."""
    low = (name or "").strip().lower()
    if low in _SERVICE_ALIASES:
        return _SERVICE_ALIASES[low]
    if low in ("", "unknown", "tcpwrapped"):
        return ""
    return re.sub(r"[^a-z0-9-]+", "-", low).strip("-")


NMAP_SV_TIMEOUT = 180
_NMAP_SV_HOST_LINE = re.compile(r"^Host: (\S+) .*Ports: (.*)$", re.MULTILINE)
_NMAP_SV_PORT = re.compile(r"(\d+)/([^/]*)/([^/]*)/([^/]*)/([^/]*)/([^/]*)/([^/]*)/")


def nmap_sv_argv(hosts: list[str], ports: list[int]) -> list[str]:
    """argv of the `nmap -sV` identification pass (greppable output on stdout)."""
    return ["nmap", "-sV", "-Pn", "-n", "-p", ",".join(str(p) for p in sorted(set(ports))),
            "-oG", "-", *hosts]


def parse_nmap_sv(output: str, wanted: set[tuple[str, int]]) -> dict[tuple[str, int], tuple[str, str]] | None:
    """Raw (service, version) of the wanted pairs found open in `nmap -sV -oG -`;
    None if the output is unreadable (no `# Nmap done` trailer: timeout or error)."""
    if "# Nmap done" not in output:
        return None
    found = {}
    for host in _NMAP_SV_HOST_LINE.finditer(output):
        for entry in _NMAP_SV_PORT.finditer(host.group(2)):
            port, state, _proto, _owner, service, _rpc, version = entry.groups()
            if state == "open" and (host.group(1), int(port)) in wanted:
                found[(host.group(1), int(port))] = (service, version)
    return found


def nmap_identify(pairs, run=None, which=shutil.which):
    """One `nmap -sV` call, inside the network perimeter, over (host, port) pairs.
    Returns ({pair: (service, version)}, reason the pass was skipped or None)."""
    pairs = [(h, p) for h, p in pairs if _is_ipv4(h)]
    if not pairs:
        return {}, "IPv6 only — the network perimeter is IPv4"
    if not which("nmap"):
        return {}, "nmap not installed"
    if run is None:
        run = offense.netns.run_isolated
    hosts = list(dict.fromkeys(h for h, _ in pairs))
    try:
        out = run(nmap_sv_argv(hosts, [p for _, p in pairs]), timeout=NMAP_SV_TIMEOUT)
    except offense.netns.NetnsError as exc:
        return {}, f"network perimeter unavailable ({exc})"
    except offense.netns.CommandTimeout:   # C1: deadline kill is a skip, not a crash (see nmap_discover)
        return {}, "nmap timed out"
    except offense.netns.CommandFailed:   # C6/C9: not-runnable / signal kill — a skip too (see nmap_discover)
        return {}, "nmap could not run"
    except OSError as exc:          # e.g. E2BIG on a huge -p list: never escape node_recon
        return {}, f"nmap could not start ({exc})"
    found = parse_nmap_sv(out, set(pairs))
    if found is None:
        return {}, "nmap output unreadable (timeout or error)"
    return found, None


TLS_PROBE_WORKERS = 32
# Ports identified per mission: each unidentified port costs one LLM author call.
_MAX_IDENTIFY_PORTS = 32


def identify_services(world: WorldModel, tls_probe=None, nmap_id=None) -> list[tuple[str, int, str, str]]:
    """Name the unnamed TCP services of in-scope hosts: TLS+HTTP probe, then one nmap -sV
    call for the rest, then a replaceable fallback name. Once per (host, port).
    Returns (host, port, name, via) with via in "tls", "nmap", "fallback"."""
    from concurrent.futures import ThreadPoolExecutor
    tls_probe = tls_probe or _tls_http_probe       # resolved at call time (test doubles)
    nmap_id = nmap_id or nmap_identify
    identified = {(e.get("host"), e.get("port")) for e in world.evidence if e.get("kind") == "identify"}
    capped = {(e.get("host"), e.get("port")) for e in world.evidence if e.get("kind") == "identify_capped"}
    # IP literals of the CURRENT scope only (same gate as pn_candidates): a name would be
    # re-resolved by the probe, and an in_scope flag may predate the scope of start_mission.
    eligible = [(h.ip, s.port) for h in world.in_scope_hosts()
                if _is_ip_literal(h.ip) and _scope_host_address(world.scope, h.ip)
                for s in h.services
                if s.proto == "tcp" and not s.name
                and (h.ip, s.port) not in identified and (h.ip, s.port) not in capped]
    budget = max(0, _MAX_IDENTIFY_PORTS - len(identified))
    targets, over = eligible[:budget], eligible[budget:]
    if over:
        listed = ", ".join(f"{h}:{p}" for h, p in over)
        print(f"[MISSION] Identification cap ({_MAX_IDENTIFY_PORTS}) reached: {len(over)} "
              f"unnamed service(s) left unidentified: {listed}")
        _audit_event("IDENTIFY_CAPPED", f"cap {_MAX_IDENTIFY_PORTS}: {listed}")
        for h, p in over:
            world.add_evidence({"kind": "identify_capped", "host": h, "port": p})
    if not targets:
        return []
    print(f"[MISSION] Identifying {len(targets)} unnamed service(s)…")
    with ThreadPoolExecutor(max_workers=min(TLS_PROBE_WORKERS, len(targets))) as pool:
        probed = list(pool.map(lambda hp: tls_probe(*hp), targets))
    tls_seen = {hp: tls for hp, (tls, _http) in zip(targets, probed)}
    results: dict[tuple[str, int], tuple[str, str | None, str]] = {}
    rest = []
    for hp, (tls, http) in zip(targets, probed):
        if tls and http:
            results[hp] = ("https", None, "tls")
        else:
            rest.append(hp)
    if rest:
        print(f"[MISSION] nmap service identification on {len(rest)} port(s) — "
              f"up to {NMAP_SV_TIMEOUT // 60} min.")
    found, skip = nmap_id(rest) if rest else ({}, None)
    if rest and skip:
        print(f"[MISSION] Service identification via nmap skipped: {skip}.")
        _audit_event("IDENTIFY_SKIP", f"nmap: {skip}")
    for hp in rest:
        raw, version = found.get(hp, ("", ""))
        name = normalize_service_name(raw)
        if name:
            results[hp] = (name, (version or None) and version[:160], "nmap")
            continue
        if raw:
            detail = raw
        elif skip:
            detail = f"skipped: {skip}"
        else:
            detail = "no answer"
        note = f"unidentified (tls: {'yes' if tls_seen[hp] else 'no'}, nmap: {detail})"[:160]
        results[hp] = ("ssl" if tls_seen[hp] else f"unknown-{hp[1]}", note, "fallback")
    out = []
    for (h, p) in targets:
        name, version, via = results[(h, p)]
        world.add_service(h, p, name=name, version=version)
        world.add_evidence({"kind": "identify", "host": h, "port": p, "name": name, "via": via})
        _audit_event("IDENTIFY", f"{h}:{p} → {name} (via {via})")
        _vprint(f"identify {h}:{p} → {name} (via {via})")
        out.append((h, p, name, via))
    named = sum(1 for *_, via in out if via != "fallback")
    print(f"[MISSION] Identification done: {named} named, {len(out) - named} handed to the LLM author.")
    return out


def explore_services(world: WorldModel, make_agent=None, log=None) -> list[tuple]:
    """Explore the named in-scope services that have no vector yet: a web service is handed
    to a domain agent that enumerates its surface and reports vectors through
    report_finding(kind="vector"). Once per (host, port) per mission (traced in the
    evidence); a non-web service is traced and announced as a no-op. Never raises: an agent
    error is captured like in node_recon. Returns the (host, port, service) explored."""
    log = log or _vprint
    if make_agent is None:
        from agents.dynamic_agent import build_task_agent as make_agent
    explored = {(e.get("host"), e.get("port")) for e in world.evidence if e.get("kind") == "explore"}
    targets = [(h.ip, s.port, s.name) for h in world.in_scope_hosts()
               if _is_ip_literal(h.ip) and _scope_host_address(world.scope, h.ip)
               for s in h.services
               if s.proto == "tcp" and s.name and (h.ip, s.port) not in explored
               and not world.vectors_for(h.ip, s.name, s.port)]
    done: list[tuple] = []
    for host, port, name in targets:
        world.add_evidence({"kind": "explore", "host": host, "port": port, "service": name})
        domain = SERVICE_DOMAIN.get(name)
        if domain != "web":
            log(f"explore {host}:{port}/{name}: no explorer for this service (skipped)")
            continue
        print(f"[MISSION] Exploring {host}:{port}/{name} for attack vectors…")
        ctx = (f"OBJECTIVE: enumerate the surface of the web service {host}:{port} ({name}), "
               f"WITHIN the scope. Use http_crawl on host '{host}', port {port}. For EACH injectable "
               f"locus found, call report_finding(kind='vector', host='{host}', port={port}, "
               f"service='{name}', ...) with a RELATIVE path (never a host) and a single param.")
        query = (f"Explore {host}:{port} ({name}) and report each attack vector "
                 f"through report_finding.")
        try:
            agent = make_agent(domain, world, ctx)
            result = agent.invoke({"messages": [("user", query)]})
            raw = result["messages"][-1].content
        except Exception as exc:  # noqa: BLE001
            raw = f"(explore error: {type(exc).__name__}: {exc})"
        world.add_evidence({"phase": "explore", "target": f"{host}:{port}", "raw": raw})
        _audit_event("EXPLORE", f"{host}:{port}/{name}: "
                     f"{len(world.vectors_for(host, name, port))} vector(s)")
        done.append((host, port, name))
    return done


# Port-scan record, kept in the mission evidence (persisted in world.json, filtered out
# of the report): mode "sweep" (recon), "pn" (scan without discovery), "pn_skipped"
# (suspect left out by the -Pn cap — recorded so it is announced once, never rescanned).
def _mark_port_scanned(world: WorldModel, hosts: List[str], mode: str) -> None:
    if hosts:
        world.add_evidence({"kind": "portscan", "hosts": list(hosts), "mode": mode})


def _port_scanned_hosts(world: WorldModel, modes: tuple | None = None) -> set:
    """Hosts recorded as port-scanned (in any mode, or only in `modes`)."""
    return {h for e in world.evidence
            if e.get("kind") == "portscan" and (modes is None or e.get("mode") in modes)
            for h in e.get("hosts", [])}


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _scope_host_address(scope, ip: str) -> bool:
    """True if `ip` is a HOST address of the CURRENT scope, like `Scope.hosts()`: inside a
    scope network, and not the network/broadcast address of a network that has more than
    two addresses (a /32 entry is a host). IP literal only: no DNS."""
    addr = ipaddress.ip_address(ip)
    for net in scope.networks:
        if addr.version != net.version or addr not in net:
            continue
        if net.num_addresses <= 2:
            return True
        if addr != net.network_address and not (net.version == 4 and addr == net.broadcast_address):
            return True
    return False


def pn_candidates(world: WorldModel) -> List[str]:
    """Hosts suspected alive, to port-scan without discovery (-Pn): in scope, known by
    an IP literal (a name would be re-resolved), without any known service, and never
    port-scanned. Only a mention (raw output, report_finding) puts such a host in the
    world model. The scope is re-checked here — the probes have no other gate and an
    `in_scope` flag may predate the scope re-applied by `start_mission`. World-model order."""
    scanned = _port_scanned_hosts(world)
    return [h.ip for h in world.in_scope_hosts()
            if not h.services and h.ip not in scanned and _is_ip_literal(h.ip)
            and _scope_host_address(world.scope, h.ip)]


_MAX_PN_HOSTS = 8  # -Pn scans per mission (a truly silent host costs the full 1-65535 range)


def pn_scan_suspects(world: WorldModel, probe, fingerprint=None, log=None,
                     limit: int = _MAX_PN_HOSTS, ports=None, workers: int = 64,
                     announce=None) -> tuple:
    """Port-scan the suspects (`pn_candidates`) without discovery: `ports` (default: the
    common ports), then the full range if nothing answers (`autonomous_discovery`). At
    most `limit` hosts per mission, all cycles together; the suspects beyond it are
    recorded "pn_skipped" so they are announced once and never rescanned. `announce(batch)`
    is called BEFORE probing (a silent host costs minutes). Returns (scanned, skipped)."""
    candidates = pn_candidates(world)
    budget = max(0, limit - len(_port_scanned_hosts(world, ("pn",))))
    batch, skipped = candidates[:budget], candidates[budget:]
    if batch:
        if announce is not None:
            announce(batch)
        autonomous_discovery(world, batch, ports or DEFAULT_RECON_PORTS, probe, fingerprint,
                             log, default_workers=workers, full_workers=256)
        _mark_port_scanned(world, batch, "pn")
    _mark_port_scanned(world, skipped, "pn_skipped")
    return batch, skipped


def _pn_trigger(world: WorldModel, host: str) -> str:
    """Why a host was suspected: "agent" (report_finding kind=suspect_host) or "mention"."""
    flagged = any(e.get("kind") == "suspect_host" and e.get("host") == host
                  for e in world.evidence)
    return "agent" if flagged else "mention"


def _http_name(host: str, port: int) -> str | None:
    """'http' if the port answers over HTTP (via the http_fingerprint tool), otherwise None."""
    from tools.registry import http_fingerprint
    out = http_fingerprint.invoke({"url": f"http://{host}:{port}/"})
    return "http" if "HTTP" in str(out) else None


# --- 5. AUTONOMOUS MISSION NODES (stateful loop) ---------------------------- #
def _recon_ports(state: MissionState) -> tuple:
    """Ports the operator's request asks for, shared by the recon and the -Pn scans:
    (ports, workers, full). Full range on an explicit request ("tous les ports",
    "scan complet", "-p-"), otherwise the common ports + the ports named in the request."""
    question, target = state.get("question", "") or "", state.get("target", "") or ""
    if wants_full_scan(question) or wants_full_scan(target):
        # Full range: parallel probing + short timeout (otherwise thousands of
        # filtered ports would drag the cycle out to the end of the timeouts).
        return list(range(1, 65536)), 256, True
    ports = sorted(set(DEFAULT_RECON_PORTS) | set(requested_ports(question))
                   | set(requested_ports(target)))
    return ports, 64, False


_MAX_RECON_HOSTS = 256  # sweep cap per mission (a /16 would mean 65k hosts × the ports)
_MAX_SILENT_IN_PROMPT = 32  # silent hosts listed to the whole-scope recon agent


def node_recon(state: MissionState, config):
    from agents.dynamic_agent import build_task_agent
    thread_id = config["configurable"]["thread_id"]
    world = get_world(thread_id)
    # Empty target = the whole scope (request with no IP): no implicit default host.
    target = (state.get("target") or "").strip()
    label = target or "whole scope"
    print(f"\n[MISSION] Reconnaissance of {label} (cycle {state.get('cycle', 0)})...")
    # Deterministic multi-host / multi-port discovery (no LLM), bounded to the scope.
    hosts = world.scope.hosts(max_hosts=_MAX_RECON_HOSTS + 1)
    if len(hosts) > _MAX_RECON_HOSTS:
        hosts = hosts[:_MAX_RECON_HOSTS]
        print(f"[MISSION] Warning: the scope holds more than {_MAX_RECON_HOSTS} hosts — only the "
              f"first {_MAX_RECON_HOSTS} ({hosts[0]} … {hosts[-1]}) are swept.")
    # Host discovery first: only the hosts that answer get port-scanned.
    candidates = hosts
    tcp_ports = sorted(set(DISCOVERY_TCP_PORTS) | set(requested_ports(state.get("question") or ""))
                       | set(requested_ports(target)))
    icmp_on = _icmp_available()
    if not icmp_on:
        print("[MISSION] ICMP ping unavailable for this user (net.ipv4.ping_group_range) "
              "— discovery goes on with TCP/UDP.")
    found = probe_live_hosts(
        candidates, tcp_ports,
        tcp=lambda h, p: _host_answers(h, p, timeout=1.0),
        udp=lambda h, p, d: _udp_answers(h, p, d, timeout=1.0),
        icmp=(lambda h: _icmp_answers(h, timeout=1.0)) if icmp_on else None)
    quiet = [h for h in candidates if h not in found]
    if quiet:
        print(f"[MISSION] nmap discovery pass on {len(quiet)} silent host(s) "
              f"— up to {NMAP_DISCOVERY_TIMEOUT // 60} min.")
        nmap_up, skip = nmap_discover(quiet, tcp_ports)
        if skip:
            print(f"[MISSION] nmap discovery pass skipped: {skip}.")
            _audit_event("DISCOVERY_SKIP", f"nmap pass: {skip}")
        for ip in nmap_up:
            found[ip] = "nmap"
    hosts = [h for h in candidates if h in found]
    n_nmap = sum(1 for h in hosts if found[h] == "nmap")
    n_probe = len(hosts) - n_nmap
    for h in hosts:
        _vprint(f"{h} alive ({found[h]})")
    # Named by the operator: port-scanned even if silent, or beyond the sweep cap.
    if (target and target not in hosts and _is_ip_literal(target)
            and world.scope.contains(target)):
        hosts.append(target)
    swept = len(candidates)
    print(f"[MISSION] Sweep: {n_probe + n_nmap}/{swept} host(s) answer "
          f"(probes: {n_probe}, nmap: {n_nmap}).")
    ports, workers, full = _recon_ports(state)
    ports_desc = "FULL RANGE 1-65535" if full else ",".join(map(str, ports))
    _vprint(f"Scope: {len(hosts)} host(s) to probe → {hosts[:10]}{' …' if len(hosts) > 10 else ''}")
    _vprint(f"Ports probed ({len(ports)}, {workers} workers): {ports_desc}")
    # Self-escalating discovery (full range if the default ports come back empty).
    probe = lambda h, p: _port_open(h, p, timeout=1.0)  # noqa: E731
    autonomous_discovery(world, hosts, ports, probe, _http_name, log=_vprint,
                         default_workers=workers)
    _mark_port_scanned(world, hosts, "sweep")
    identify_services(world)
    _found = [f"{s.host}:{s.port}/{s.name or '?'}" for h in world.in_scope_hosts() for s in h.services]
    _vprint(f"In-scope services after discovery ({len(_found)}): {_found or 'NONE'}")
    _audit_event("RECON", f"{label} cycle {state.get('cycle', 0)}: {n_probe + n_nmap}/{swept} host(s) "
                 f"answering (probes: {n_probe}, nmap: {n_nmap}), {len(ports)} port(s) probed, "
                 f"{len(_found)} in-scope service(s): " + (", ".join(_found) if _found else "none"))
    _ports_for_agent = ("the full range 1-65535" if full
                        else f"the common ports ({','.join(map(str, ports))})")
    live: List[str] = []

    def _known_services(host_list) -> str:
        entries = [f"{s.host}:{s.port}/{s.name or '?'}"
                   for h in world.in_scope_hosts() if h.ip in host_list for s in h.services]
        if not entries:
            return ""
        known = ", ".join(entries[:_MAX_SILENT_IN_PROMPT])
        more = len(entries) - _MAX_SILENT_IN_PROMPT
        if more > 0:
            known += f" (+{more} more)"
        return (f" Services already found open: {known}. "
                f"Count them among the open services you report.")

    if target:
        ctx = (f"OBJECTIVE: scout {target}. For EACH open service, call "
               f"report_finding(kind='service', host='{target}', service=<name>, port=<port>).")
        ctx += _known_services([target])
        query = (f"Scan the target {target}. Use nmap_scan if available, otherwise tcp_port_check "
                 f"on {_ports_for_agent}. "
                 f"Report each open service through report_finding.")
    else:
        # Whole scope: the agent deepens the hosts the sweep found alive. The sweep
        # already covered every scope host; with nothing alive there is nothing to hand over.
        live = [h.ip for h in world.in_scope_hosts() if h.services]
        hosts_txt = ", ".join(live)
        ctx = (f"OBJECTIVE: scout the in-scope hosts {hosts_txt}. For EACH open service, call "
               f"report_finding(kind='service', host=<host IP>, service=<name>, port=<port>).")
        ctx += _known_services(live)
        silent = [h for h in candidates if h not in hosts]
        if silent:
            shown = ", ".join(silent[:_MAX_SILENT_IN_PROMPT])
            more = len(silent) - _MAX_SILENT_IN_PROMPT
            ctx += (f" In-scope hosts silent to the discovery sweep: {shown}"
                    + (f" (+{more} more)" if more > 0 else "")
                    + ". If you have reason to think one of them is alive, call "
                      "report_finding(kind='suspect_host', host=<IP>, detail=<reason>).")
        query = (f"Scan each of these in-scope hosts, one at a time: {hosts_txt}. Use nmap_scan "
                 f"if available, otherwise tcp_port_check on {_ports_for_agent}. "
                 f"Report each open service through report_finding, with its host.")
    if target or live:
        agent = build_task_agent("network", world, ctx)
        try:
            result = agent.invoke({"messages": [("user", query)]})
            raw = result["messages"][-1].content
        except Exception as exc:  # noqa: BLE001
            raw = f"(recon error: {type(exc).__name__}: {exc})"
    else:
        raw = "(whole scope: no live host found by the sweep — recon agent not called)"
        print("[MISSION] No live host found in the scope.")
    world.add_evidence({"phase": "recon", "target": label, "raw": raw})
    # Fallback: infer services from the raw text if the agent did not report everything.
    # Only with a single target: on the whole scope the raw text does not say which
    # host a service belongs to, and report_finding already carries it.
    for svc in (_parse_services(raw) if target else []):
        port = next((int(p) for p, s in PORT_TO_SERVICE.items() if s == svc), 0)
        world.add_service(target, port, name=svc)
    explore_services(world)
    services = sorted({s.name for h in world.in_scope_hosts() for s in h.services if s.name})
    return {"recon_results": raw, "discovered_services": services,
            "max_cycles": state.get("max_cycles", _default_max_cycles())}


def _service_has_vectors(world: WorldModel, host: str, service: str, port: int) -> bool:
    return bool(world.vectors_for(host, service, port))


def _dry_services(world: WorldModel, catalog, planned) -> List[str]:
    """"Dry" in-scope services to hand to the LLM author: non-empty name, absent
    from the planned tasks, and with no technique OR with all techniques
    already tried (a real catalog gap, not a wait on prerequisites)."""
    planned_services = {t.get("service") for t in planned}
    out: List[str] = []
    for h in world.in_scope_hosts():
        for svc in h.services:
            name = svc.name
            if not name or name in planned_services or name in out:
                continue
            techs = techniques_for(catalog, name)
            if (_service_has_vectors(world, h.ip, name, svc.port)
                    and not any("vector" in (t.requires or ()) for t in techs)):
                out.append(name)   # vectors but no vector technique: hand to the author
                continue
            if all(any(k[0] == h.ip and k[1] == name and k[2] == t.id and k[4] == svc.port
                       for k in world.technique_ledger) for t in techs):
                out.append(name)
    return out


def _author_attempts(world: WorldModel, service: str) -> int:
    """How many times the LLM author has been invoked for this service in the
    mission. Counts `llm_author_attempt` (traced BEFORE each call), so a call
    that produced nothing still counts — this is what bounds retries at the cap."""
    return sum(1 for e in world.evidence
               if e.get("kind") == "llm_author_attempt" and e.get("service") == service)


def _authorable_services(world: WorldModel, catalog) -> List[str]:
    """Exhausted services that the LLM author has not yet handled in this mission."""
    return [s for s in _dry_services(world, catalog, []) if _author_attempts(world, s) < _author_tries()]


def _runnable_tasks(tasks, catalog, netns_missing: bool, world) -> List[Dict[str, Any]]:
    """The planned tasks that would actually execute this cycle. A task stays planned
    without being runnable when its tool is missing (Option Y escalation), when the
    network perimeter is absent (operator/llm path), in propose-only (an llm technique
    is proposed, never executed), or — A3, invariant 8 — when an `llm` technique's own
    binary is neither trusted nor operator-authorised (it must clear the authorisation
    gate first). `world` is MANDATORY: the allow set is computed inside (via
    `_llm_tool_verdict`) so the route and decide share ONE verdict — a disagreement
    between them was livelock #2."""
    runnable = []
    for t in tasks:
        tech = technique_by_id(catalog, t["technique_id"])
        if not technique_available(tech):
            continue
        if netns_missing and tech.provided_by in ("operator", "llm"):
            continue
        if is_propose_only() and tech.provided_by == "llm":
            continue
        if tech.provided_by == "llm" and _llm_tool_verdict(tech, catalog, world)[0] != "ok":
            continue
        runnable.append(t)
    return runnable


def _author_turn(world: WorldModel, catalog, tasks, netns_missing: bool) -> List[str]:
    """Services to hand to the LLM author NOW: the authorable ones, but only when no
    planned task can run (otherwise the plan itself makes progress) and what the author
    writes could run (network perimeter present).

    ONE definition, shared by `node_decide` (which authors) and `route_after_integrate`
    (which continues for it). When the two disagreed — decide waited for an EMPTY plan
    while the route only looked at RUNNABLE tasks — a planned-but-blocked technique
    starved the author and the route looped on a decide that did nothing, up to the
    cycle cap."""
    if netns_missing or _runnable_tasks(tasks, catalog, netns_missing, world):
        return []
    return _authorable_services(world, catalog)


def _redact(text: str, secrets) -> str:
    """Mask (***) the known secrets AND high-entropy tokens (hash/key/
    token, even unknown ones) before the text goes to the LLM."""
    for s in secrets:
        if s and len(s) >= 3:
            text = text.replace(s, "***")
    return offense.catalog_author._HIGH_ENTROPY.sub("***", text)


def _execute_excerpt(world: WorldModel, tech_id: str, host: str,
                     secrets=(), limit: int = 200) -> str:
    """What the author needs to know about the last attempt of (tech_id, host).

    Executed: the HEAD and the TAIL of the output (a tool prints its banner first
    and its error last — the head alone hid a "file not found" behind a normal-
    looking banner), redacted of known secrets THEN truncated (the order avoids any
    secret cut in half). Blocked before execution (unfillable placeholder, missing
    tool, out-of-scope literal): the reason, so the author stops re-proposing the
    same unusable template."""
    raw = ""
    raw_rendered = ""     # N2: raw of the last execute evidence carrying a real `rendered` command
    reason = ""
    for e in world.evidence:
        if e.get("technique") != tech_id or e.get("host") != host:
            continue
        if e.get("phase") == "execute":
            raw = e.get("raw", "") or ""
            if e.get("rendered"):
                raw_rendered = raw
        elif e.get("kind") == "missing_input":
            reason = f"not executed: required input(s) not available: {e.get('fields', '')}"
        elif e.get("kind") == "tool_request":
            reason = f"not executed: required tool missing: {e.get('tool', '')}"
        elif e.get("kind") == "out_of_scope":
            reason = f"not executed: host(s) out of scope: {e.get('literals', '')}"
    # Prefer the REAL last command's output (evidence with `rendered`) over the agent's final
    # summary evidence (no `rendered`): the summary rarely carries the content the author needs.
    raw = raw_rendered or raw
    if not raw:
        return reason or "(no output captured)"
    cleaned = _redact(str(raw).replace("\n", " ").replace("\r", " "), secrets)
    if len(cleaned) <= 2 * limit:
        return cleaned
    return cleaned[:limit] + " […] " + cleaned[-limit:]


_RAG_AUTHOR_K = 4
_RAG_AUTHOR_EXCERPT = 500


def _rag_for_author(service: str, search=None) -> str:
    """RAG excerpts (operator notes + promoted techniques) useful to the LLM
    author for `service`. Each excerpt is bounded; the source is flagged. Never
    raises: RAG unavailable or empty → empty string (the author works without)."""
    try:
        if search is None:
            from agents.pirate_agent import vectorstore
            search = lambda q, k: vectorstore.similarity_search(q, k=k)  # noqa: E731
        docs = search(f"Authorized enumeration and attack techniques for the {service} service",
                      _RAG_AUTHOR_K) or []
        parts = []
        for d in docs:
            text = " ".join(str(getattr(d, "page_content", "") or "").split())
            if not text:
                continue
            meta = getattr(d, "metadata", None) or {}
            label = "promoted technique" if meta.get("source") == "llm_authored" else "note"
            parts.append(f"- ({label}) {text[:_RAG_AUTHOR_EXCERPT]}")
        return "\n".join(parts)
    except Exception as exc:  # noqa: BLE001 - best-effort, never blocking
        _vprint(f"RAG unavailable for the author: {type(exc).__name__}")
        return ""


# D1 point 8: one factual sentence, shared by the author context and the agent ReAct context,
# telling the LLM the command's cwd is a writable per-mission scratch dir (the rest of the
# repository is read-only in the namespace). "working directory" is the stable keyword.
_WORKDIR_NOTE = ("The command's current working directory is a writable per-mission scratch "
                 "directory (the rest of the project is read-only), so a tool writing output "
                 "may use a relative path there.")


def _author_context(world: WorldModel, service: str, extra: str = "", allow=()) -> str:
    """Real mission context for the LLM author of a technique on `service`.

    Assembled from the WorldModel: version(s)/port(s) of the targeted service on
    in-scope hosts, neighboring services, principals of the applicable credentials, and
    the techniques already tried for this service with a truncated excerpt of their
    result. Output excerpts are REDACTED of known secrets (masked
    with ***); only credential principals are cited — this text goes
    to the LLM, like the context of the existing agent path.
    """
    secrets = [c.secret for c in world.credentials if c.secret]
    lines: List[str] = []
    targets: List[str] = []
    neighbors = set()
    for h in world.in_scope_hosts():
        for s in h.services:
            if s.name == service:
                targets.append(f"{h.ip}:{s.port} ({s.version or 'unknown version'})")
            elif s.name:
                neighbors.add(s.name)
    lines.append("Targeted service: " + ("; ".join(targets) if targets else service))
    if neighbors:
        lines.append("Other services on the host(s): " + ", ".join(sorted(neighbors)))
    vkinds = sorted({v.vector_kind for v in world.vectors
                     if v.service == service and v.vector_kind})
    if vkinds:
        lines.append("Vector kinds present on this service: " + ", ".join(vkinds))
    principals = [c.principal for c in world.creds_applicable(service)]
    lines.append("Available credentials (principals): "
                 + (", ".join(principals) if principals else "none"))
    # A4: tell the author, factually, what is executable. A technique whose tool is not here
    # cannot run — it would block until the operator authorises it (A3).
    allowed = _announced_binaries(allow)   # C6: drop Python-wrapper names (not runnable binaries)
    lines.append("Executable binaries (operator allowlist): "
                 + (", ".join(allowed) if allowed else "none")
                 + ". Shells/interpreters/wrappers (bash, python, nc, ...) are NEVER executable; "
                 "a tool not on this list is refused until the operator authorises it.")
    if offense.netns.get_mission_workdir() is not None:   # F4: only when a work dir is armed
        lines.append(_WORKDIR_NOTE)
    _declined = sorted({e.get("tool", "") for e in world.evidence
                        if e.get("kind") == "tool_allow_declined" and e.get("tool")})
    if _declined:
        lines.append("Tools the operator REFUSED this mission (do not propose them): "
                     + ", ".join(_declined))
    tried: List[str] = []
    for (h_ip, svc, tech_id, _fp, port), status in world.technique_ledger.items():
        if svc != service:
            continue
        tried.append(f"{tech_id} on {h_ip}:{port} -> {status}; result: "
                     + _execute_excerpt(world, tech_id, h_ip, secrets))
    if tried:
        lines.append("Already tried (DO NOT propose again):\n- " + "\n- ".join(tried))
    else:
        lines.append("No technique tried yet for this service.")
    rejected = [f"{e.get('id', '?')} ({e.get('reason', '')}): {e.get('template', '')}"
                for e in world.evidence
                if e.get("kind") == "llm_tech_rejected" and e.get("service") == service]
    if rejected:
        lines.append("Proposals REJECTED by the guardrails (do NOT resubmit these "
                     "templates; fix the reason):\n- " + "\n- ".join(rejected))
    if extra:
        lines.append("Knowledge (RAG: operator notes and already-promoted techniques, "
                     "to adapt — do not copy any literal value):\n" + extra)
    return "\n".join(lines)


def _message_text(content) -> str:
    """Flatten an LLM message `.content` to text. A thinking model returns a LIST of
    blocks (thinking/text/...), not a string; the author parses JSON text, so the text
    blocks are concatenated and non-text blocks dropped. A bare string passes through;
    a refusal (no blocks) yields ""."""
    if isinstance(content, str):
        return content
    parts = []
    for b in (content or []):
        if isinstance(b, dict):
            if b.get("type") == "text" and isinstance(b.get("text"), str):
                parts.append(b["text"])
        elif isinstance(b, str):
            parts.append(b)
    return "".join(parts)


def node_decide(state: MissionState, config):
    thread_id = config["configurable"]["thread_id"]
    world = get_world(thread_id)
    tasks = plan_tasks(world, _effective_catalog(thread_id))
    # The author takes over when nothing planned can RUN — not only on an empty plan: a
    # technique blocked on a missing tool (or merely proposed) stays planned, and must not
    # starve the other dry services. Same test as the route (see `_author_turn`).
    to_author = _author_turn(world, _effective_catalog(thread_id), tasks,
                             bool(state.get("netns_missing")))
    if to_author:
        authored = False
        _author_meta = {}

        def _author_invoke(p):
            # Capture the refusal signal (stop_reason) for _record_fail, and flatten a
            # list-shaped .content (thinking models return blocks, not a string) to the
            # JSON text the author parses. A refusal yields "" (no text blocks).
            _author_meta.clear()
            msg = author_llm.invoke(p)
            rm = getattr(msg, "response_metadata", None) or {}
            _author_meta["stop_reason"] = rm.get("stop_reason")
            _author_meta["stop_details"] = rm.get("stop_details")
            return _message_text(msg.content)
        for svc in to_author:
            world.add_evidence({"kind": "llm_author_attempt", "service": svc})
            kw = {"vector_mode": True} if any(v.service == svc for v in world.vectors) else {}

            def _record_reject(tid, reason, tpl, _svc=svc):
                # Persisted so the author sees, on its next attempt for this service,
                # which templates the guardrails refused and why (see _author_context).
                world.add_evidence({"kind": "llm_tech_rejected", "service": _svc,
                                    "id": tid, "reason": reason, "template": tpl})

            def _record_fail(reason, _svc=svc):
                # The author produced NOTHING usable for a reason OTHER than a guardrail
                # rejection (errored/failed call, unreadable or ill-typed output). Recorded
                # so a broken author model (bad id, auth, refusal) is VISIBLE in world.json,
                # not just a bare llm_author_attempt. Redacted (defense in depth).
                if _author_meta.get("stop_reason") == "refusal":
                    _sd = _author_meta.get("stop_details")
                    _cat = _sd.get("category") if isinstance(_sd, dict) else None
                    reason = ("author refused by safety classifier (stop_reason=refusal"
                              + (f", category={_cat}" if _cat else "") + ")")
                _secrets = [c.secret for c in world.credentials if c.secret]
                _secrets += [s.lower() for s in _secrets]
                world.add_evidence({"kind": "llm_author_failed", "service": _svc,
                                    "reason": _redact(reason, _secrets)})
            tech = offense.catalog_author.author_technique(
                svc, _author_context(world, svc, extra=_rag_for_author(svc),
                                     allow=_trusted_allow_set(_effective_catalog(thread_id), world)),
                _author_invoke,
                on_reject=_record_reject, on_fail=_record_fail, **kw)
            if tech:
                _MISSION_CATALOG.setdefault(thread_id, []).append(tech)
                try:
                    offense.catalog_author.persist_llm_technique(tech, thread_id)
                except Exception as exc:  # noqa: BLE001 - best-effort
                    _vprint(f"LLM technique persistence failed: {type(exc).__name__}")
                world.add_evidence({"kind": "llm_technique", "service": svc, "id": tech.id})
                _audit_event("AUTHORED", f"{svc}: {tech.id} (tool={tech.tool or '-'})")
                authored = True
        if authored:
            tasks = plan_tasks(world, _effective_catalog(thread_id))
    _vprint("Planned tasks: " + str(
        [f"{t['host']}:{t['port']}/{t['service']}→{t['technique_id']}" for t in tasks] or "none"))
    services = state.get("discovered_services", [])
    rag = ""
    if services:
        try:
            from agents.pirate_agent import vectorstore
            docs = vectorstore.similarity_search(
                "Authorized attack and enumeration techniques for: " + ", ".join(services), k=3)
            rag = "\n\n---\n\n".join(d.page_content for d in docs)
        except Exception as exc:  # noqa: BLE001
            rag = f"(RAG unavailable: {type(exc).__name__})"
    _audit_event("DECIDE", f"cycle {state.get('cycle', 0)}: {len(tasks)} task(s): "
                 + (", ".join(f"{t['technique_id']}@{t['host']}:{t.get('port', 0)}" for t in tasks)
                    if tasks else "none"))
    print(f"[MISSION] Decision: {len(tasks)} task(s) planned for this cycle.")
    return {"planned": tasks, "rag_context": rag}


def _tool_catalog_names() -> set[str]:
    """Lowercased names of the Python wrapper tools in TOOL_CATALOG (http_get, tcp_port_check, ...).
    A builtin technique may declare one as its `tool`, so it can enter the trusted allow set — but
    it is NOT an executable binary: run_offensive_command would 127 on it. C6: never announce one as
    executable."""
    from tools.registry import TOOL_CATALOG   # lazy: avoid an import cycle
    return {getattr(t, "name", "").lower() for tools in TOOL_CATALOG.values() for t in tools
            if getattr(t, "name", "")}


def _announced_binaries(allow) -> list[str]:
    """The allow set as announced to the agent/author (A4): operator-authorised binaries, sorted,
    minus the Python wrapper names (C6) — a name the executor could never actually run as a binary."""
    wrappers = _tool_catalog_names()
    return sorted(a for a in (allow or ()) if a and a.lower() not in wrappers)


def _trusted_allow_set(catalog, world=None) -> set[str]:
    """Binaires autorises pour l'executeur agentique : les outils des techniques de CONFIANCE
    (builtin + operator), les binaires des wrappers Python du registre, l'allowlist persistante
    approuvee par l'operateur (offense.tool_allowlist) et les outils autorises pour CETTE mission
    (evidences `tool_allowed` du `world`, A3). Une technique `llm` n'ajoute JAMAIS son outil : le
    LLM ne doit pas pouvoir etendre la barriere ; seul l'operateur le fait. Le deny-list prime
    toujours (verifie dans binary_allowed) et les entrees du fichier sont validees au chargement."""
    allow = {os.path.basename((t.tool or "").strip()).lower()
             for t in catalog
             if (t.tool or "").strip() and t.provided_by in ("builtin", "operator")}
    allow.discard("")
    allow |= {"nmap", "smbclient"}   # binaires lances par les wrappers Python de TOOL_CATALOG
    allow |= offense.tool_allowlist.load_allowed_tools()   # allowlist persistante de l'operateur
    if world is not None:
        # Outils autorises pour CETTE mission par l'operateur (A2/A3). On ne fait confiance qu'aux
        # evidences marquees `via` par le gate/les fonctions d'enregistrement (install/prompt) :
        # un outil agentique comme report_finding peut ecrire une evidence de `kind` arbitraire
        # mais JAMAIS ce champ `via`, donc le LLM ne peut pas forger une autorisation (D1 : seul
        # l'operateur etend l'allowlist). Le deny-list prime de toute facon dans binary_allowed.
        allow |= {e.get("tool", "").lower() for e in world.evidence
                  if e.get("kind") == "tool_allowed" and e.get("tool")
                  and e.get("via") in ("install", "prompt")}
        allow.discard("")
    return allow


def _llm_tool_verdict(tech, catalog, world):
    """Classify an `llm` technique's OWN binary against the trusted allow set (A3). Returns
    `(code, binary)` from `classify_binary`. Shared by `node_execute`'s pre-check and
    `_runnable_tasks` so the two NEVER disagree (that disagreement was livelock #2). Classifies
    the `command_template` itself — a path like `./x` stays 'invalid', never 'not_allowed'."""
    return offense.guardrails.classify_binary(
        tech.command_template or "", _trusted_allow_set(catalog, world))


def _tech_attempts() -> int:
    """Budget de tentatives par technique (env PIRATECREW_TECH_ATTEMPTS, plancher 1, defaut 3 si
    la valeur est absente ou non numerique)."""
    try:
        return max(1, int(os.environ.get("PIRATECREW_TECH_ATTEMPTS", "3")))
    except ValueError:
        return 3


def _refusal_class(reason: str) -> str:
    """Short, secret-free class for a binary refusal — the audit and the operator detail log
    THIS, never the raw reason, which echoes argv0 (a secret may sit in command position). (B2/B4)"""
    return "deny" if "interpreter/shell/wrapper" in reason else "not_allowed"


_DEFAULT_EXEC_TIMEOUT = 120


def _tech_timeout(tech) -> int:
    """Per-technique execution deadline in seconds (C2a/Q5). operator/builtin techniques may set
    `timeout_s` (validated to [1, 600] by the loader); the LLM author never does — a hung tool it
    chose would otherwise stay open as long as it liked — so llm techniques always get the default."""
    if getattr(tech, "provided_by", "") == "llm":
        return _DEFAULT_EXEC_TIMEOUT
    return getattr(tech, "timeout_s", None) or _DEFAULT_EXEC_TIMEOUT


def make_run_offensive_command_tool(world, tech, host, port, creds, context, allow,
                                    *, max_attempts=None, execute=None, state=None):
    """Outil ReAct lie au monde + a la tache. L'agent passe un GABARIT de commande (placeholders,
    JAMAIS un secret litteral) ; on rend dans le code (le secret ne transite pas par le LLM), on
    verifie l'allowlist de binaires, on execute via l'executeur garde-fou + netns, on redacte la
    sortie rendue a l'agent, on persiste CHAQUE tentative comme evidence, borne par un budget."""
    from langchain_core.tools import tool
    if max_attempts is None:
        max_attempts = _tech_attempts()
    if execute is None:
        execute = offense.executor.execute_command
    # Redaction set: the known secrets AND their lowercase form — binary_allowed lowercases
    # argv0, so a secret that reaches a refusal message appears lowered (_redact does an
    # exact-case replace).
    _base = [c.secret for c in world.credentials if c.secret]
    secrets = list(dict.fromkeys(_base + [s.lower() for s in _base]))
    # `state` is optional and caller-observable: node_execute passes its own dict in so it
    # can tell, after the agent loop, whether anything actually ran (fail-closed netns).
    if state is None:
        state = {}
    state.setdefault("n", 0)

    @tool
    def run_offensive_command(command: str) -> str:
        """Lance UNE commande offensive contre la cible autorisee et renvoie sa sortie (redactee).
        `command` est un GABARIT utilisant les placeholders {target} {port} {user} {password}
        {hash} {domain} {share} {path} {param} - n'y mets JAMAIS un identifiant/secret en clair,
        le systeme les remplit. Ajuste flags/chemins/wordlists/ports et rappelle si ca echoue.
        Seuls les binaires du catalogue sont permis (pas de shell/interpreteur). Arrete-toi des
        que le signal de succes apparait."""
        if state["n"] >= max_attempts:
            return f"No attempts left (budget {max_attempts}). Stop and report what you found."
        state["n"] += 1
        n = state["n"]
        subs = _render_subs(host, port, creds=creds, context=context)
        ok_fields, why = _bare_fields_only(command, set(subs))
        if not ok_fields:
            # Fail-visible refusal (counts against the budget), never the raw template:
            # closes both the secret-fragmentation trick and the unfillable placeholder.
            _audit_event("EXEC_TOOL", f"{tech.tool or tech.id} -> refused:fields")
            state.setdefault("refusals", []).append("fields")   # B2: nothing executed
            return _redact(f"[attempt {n}/{max_attempts}] refused: {why}.", secrets)
        rendered = command.format(**subs)   # fields validated (bare + known): no .format tricks
        ok, b = offense.guardrails.binary_allowed(rendered, allow)   # b: the binary if ok, else the reason
        if not ok:
            _cls = _refusal_class(b)
            _audit_event("EXEC_TOOL", f"{tech.tool or tech.id} -> refused:{_cls}")
            state.setdefault("refusals", []).append(_cls)   # B2: nothing executed
            # _redact: the reason (`b`) echoes argv0 derived from the rendered command, which
            # could be a credential the agent placed in command position — never hand it back raw.
            return _redact(f"[attempt {n}/{max_attempts}] refused: {b}. "
                           "Use an allowed catalog binary.", secrets)
        status, raw = execute(rendered, timeout=_tech_timeout(tech))
        state.setdefault("statuses", []).append(status)   # B2: per-attempt outcome, for node_execute
        if status == "blocked_no_netns":
            state["netns_block"] = True
        else:
            state["ran"] = True
        world.add_evidence({"phase": "execute", "technique": tech.id, "host": host,
                            "rendered": rendered, "raw": raw, "status": status, "attempt": n})
        _audit_event("EXEC_TOOL", f"{b} -> {status}")   # B4: the binary REALLY run (allowlisted), never a secret
        if status in ("done", "timeout"):
            # C2: a 'timeout' leaves partial output that may carry a finding — reconcile it too, not
            # only on 'done'. opens_session stays done-only: a killed command opened no session.
            reconcile_evidence(world, raw)
            if status == "done" and tech.opens_session and tech.success_signal and tech.success_signal in (raw or ""):
                world.add_session(Session(host=host, channel=(tech.tool or tech.id),
                                          via_cred=(creds[0].principal if creds else None),
                                          authorized=False))
        out = _redact(str(raw), secrets)
        limit = 1500
        if len(out) > 2 * limit:
            out = out[:limit] + " [...] " + out[-limit:]
        return f"[attempt {n}/{max_attempts}] status={status}\n{out}"

    return run_offensive_command


def _not_executed_detail(off_state: dict) -> str:
    """Honest detail for an agent technique where no attempt completed: it says WHY nothing
    ran (refusals by class, execution errors, or no command at all), so the operator does
    not read an empty result as a real negative finding (R10 / B2)."""
    from collections import Counter
    refusals = off_state.get("refusals", [])
    statuses = off_state.get("statuses", [])
    parts = []
    if refusals:
        by = ", ".join(f"{cls}×{k}" for cls, k in sorted(Counter(refusals).items()))
        parts.append(f"{len(refusals)} attempt(s) refused ({by})")
    n_err = statuses.count("error")
    if n_err:
        parts.append(f"{n_err} execution error(s)")
    # C7: commands submitted then stopped by a guardrail (blocked_out_of_scope / blocked_shell_meta
    # / blocked_destructive, or a vanished perimeter) WERE launched — count them by class so the
    # operator does not read "no command was launched" when a guardrail did the stopping.
    blocked = Counter(s for s in statuses if s.startswith("blocked_"))
    if blocked:
        by = ", ".join(f"{cls}×{k}" for cls, k in sorted(blocked.items()))
        parts.append(f"{sum(blocked.values())} command(s) blocked ({by})")
    if not parts:
        parts.append("no command was launched")
    return "Technique not executed: " + "; ".join(parts) + "."


# LangGraph's create_react_agent emits this as the final message when it hits `recursion_limit`.
# It is a control sentinel, never a result — R6 replaces it with a summary of the tool output.
_REACT_RECURSION_SENTINEL = "Sorry, need more steps to process this request."

# Mandatory tools every task agent carries (agents/dynamic_agent.py) that execute NOTHING against
# a target: their output is not a real command's output and must not keep a technique at 'done'.
_BOOKKEEPING_TOOLS = {"report_finding", "log_audit_event", "scope_check"}


def node_execute(state: MissionState, config):
    thread_id = config["configurable"]["thread_id"]
    world = get_world(thread_id)
    reports: List[Dict[str, Any]] = []
    for task in state.get("planned", []):
        tech = technique_by_id(_effective_catalog(thread_id), task["technique_id"])
        port = int(task.get("port", 0) or 0)
        inputs_fp = task.get("inputs_fp", "")
        # "Missing tool" escalation (Option Y): required tool absent ⇒ we do not
        # execute, we flag it, and we do NOT mark the technique (it stays
        # replannable after the tool is installed + the mission is relaunched).
        if not technique_available(tech):
            msg = f"Required tool missing: {tech.tool}"
            world.add_evidence({"kind": "tool_request", "tool": tech.tool,
                                "technique": tech.id, "host": task["host"]})
            reports.append({"technique": tech.id, "host": task["host"],
                            "service": task["service"], "port": port, "inputs_fp": inputs_fp,
                            "status": "blocked_missing_tool", "tool": tech.tool, "detail": msg,
                            "provided_by": tech.provided_by})
            continue
        # DETERMINISTIC offensive path (operator only): rendering + guarded executor,
        # never through the LLM agent. `llm` and `builtin` go through the ReAct agent
        # (equipped with run_offensive_command); `llm` keeps its pre-gates below.
        if tech.provided_by == "operator":
            creds = world.creds_applicable(task["service"])
            # Scope (reference check): every LITERAL host in the template must be
            # in-scope — names are resolved. {target} is in-scope by construction;
            # {domain}/{share} are identities, not hosts. Out of scope -> we do not
            # execute, we report to the operator (who can add it to the scope).
            from offense.guardrails import scope_literal_violations as _scope_literal_violations
            _bad_scope = _scope_literal_violations(tech.command_template)
            if _bad_scope:
                detail = (f"Host(s) out of scope: {', '.join(_bad_scope)} — "
                          f"add them to the scope (scope.txt) to authorize them.")
                world.add_evidence({"kind": "out_of_scope", "technique": tech.id,
                                    "host": task["host"], "literals": ", ".join(_bad_scope)})
                reports.append({"technique": tech.id, "host": task["host"], "service": task["service"],
                                "port": port, "inputs_fp": inputs_fp,
                                "status": "blocked_out_of_scope", "detail": detail})
                continue
            # Fail-visible refusal of a template with an unfillable placeholder (e.g. {share}
            # with no value): we do NOT execute a raw template (literal braces), we
            # report the missing input. The ledger marks it 'tried' (loop-safe).
            _ctx = task.get("context") or None
            _subs = _render_subs(task["host"], port, creds=creds, context=_ctx)
            _missing = sorted({f for f in _template_fields(tech.command_template) if f not in _subs})
            if _missing:
                detail = f"Required input(s) not available: {', '.join(_missing)}"
                world.add_evidence({"kind": "missing_input", "technique": tech.id,
                                    "host": task["host"], "fields": ", ".join(_missing)})
                reports.append({"technique": tech.id, "host": task["host"], "service": task["service"],
                                "port": port, "inputs_fp": inputs_fp,
                                "status": "blocked_missing_input", "detail": detail})
                continue
            rendered = _render_template(tech.command_template, task["host"], port, creds=creds,
                                        context=_ctx)
            status, raw = offense.executor.execute_command(rendered, timeout=_tech_timeout(tech))
            world.add_evidence({"phase": "execute", "technique": tech.id, "host": task["host"],
                                "raw": raw, "rendered": rendered})
            if status == "done":
                reconcile_evidence(world, raw)
                if tech.opens_session and tech.success_signal and tech.success_signal in raw:
                    world.add_session(Session(host=task["host"], channel=(tech.tool or tech.id),
                                              via_cred=(creds[0].principal if creds else None),
                                              authorized=False))
            reports.append({"technique": tech.id, "host": task["host"], "service": task["service"],
                            "port": port, "inputs_fp": inputs_fp, "status": status, "detail": raw})
            continue
        if tech.provided_by == "llm":
            # Pre-gates identical to the deterministic path (same report statuses).
            if is_propose_only():
                reports.append({"technique": tech.id, "host": task["host"],
                                "service": task["service"], "port": port, "inputs_fp": inputs_fp,
                                "status": "proposed_awaiting_operator",
                                "detail": "LLM technique proposed, awaiting operator validation."})
                continue
            from offense.guardrails import scope_literal_violations as _scope_literal_violations
            _bad_scope = _scope_literal_violations(tech.command_template)
            if _bad_scope:
                detail = (f"Host(s) out of scope: {', '.join(_bad_scope)} — "
                          f"add them to the scope (scope.txt) to authorize them.")
                world.add_evidence({"kind": "out_of_scope", "technique": tech.id,
                                    "host": task["host"], "literals": ", ".join(_bad_scope)})
                reports.append({"technique": tech.id, "host": task["host"], "service": task["service"],
                                "port": port, "inputs_fp": inputs_fp,
                                "status": "blocked_out_of_scope", "detail": detail})
                continue
            _g_creds = world.creds_applicable(task["service"])
            _g_subs = _render_subs(task["host"], port, creds=_g_creds,
                                   context=task.get("context") or None)
            _g_missing = sorted({f for f in _template_fields(tech.command_template)
                                 if f not in _g_subs})
            if _g_missing:
                detail = f"Required input(s) not available: {', '.join(_g_missing)}"
                world.add_evidence({"kind": "missing_input", "technique": tech.id,
                                    "host": task["host"], "fields": ", ".join(_g_missing)})
                reports.append({"technique": tech.id, "host": task["host"], "service": task["service"],
                                "port": port, "inputs_fp": inputs_fp,
                                "status": "blocked_missing_input", "detail": detail})
                continue
            # A3 pre-check (llm ONLY): classify the technique's own binary against the trusted
            # allow set (operator-authorised tools included, A1). Non-'ok' means the agentic
            # executor would always refuse it, so we never launch the agent: deny/invalid or an
            # unsafe name -> set aside at integrate (never offered); a plain unknown binary ->
            # blocked_tool_not_allowed, which integrate turns into an authorisation request.
            _code, _bin = _llm_tool_verdict(tech, _effective_catalog(thread_id), world)
            if _code != "ok":
                _deny = (_code in ("deny", "invalid")
                         or not offense.toolinstall.valid_tool_name(_bin or ""))
                reports.append({"technique": tech.id, "host": task["host"], "service": task["service"],
                                "port": port, "inputs_fp": inputs_fp,
                                "status": "blocked_tool_not_allowed", "tool": (_bin or tech.tool or ""),
                                "deny": _deny, "provided_by": "llm",
                                "detail": ("Tool not authorised for this mission: "
                                           f"{_bin or tech.tool or '(unparsable)'}")})
                continue
        # Agent path (llm + builtin): ReAct agent equipped with run_offensive_command.
        from agents.dynamic_agent import build_task_agent
        domain = SERVICE_DOMAIN.get(task["service"], tech.domain or "network")
        creds = world.creds_applicable(task["service"])
        _ctx = task.get("context") or None
        allow = _trusted_allow_set(_effective_catalog(thread_id), world)
        off_state = {}
        off_tool = make_run_offensive_command_tool(world, tech, task["host"], port, creds,
                                                   _ctx, allow, state=off_state)
        start = tech.command_template or ""   # template (placeholders), never a rendered secret
        # F4: announce the scratch dir only when one is armed (else the repo is fully read-only).
        _wd_note = f"{_WORKDIR_NOTE} " if offense.netns.get_mission_workdir() is not None else ""
        ctx = (f"OBJECTIVE: run the technique '{tech.id}' ({tech.name}) on "
               f"{task['host']}:{port} / service {task['service']}, WITHIN the scope. "
               f"Expected tool: {tech.tool or '(provided tools)'}. "
               f"Executable binaries (allowlist): {', '.join(_announced_binaries(allow)) or '(none)'}; "
               "shells/interpreters/wrappers are never allowed. "
               f"{_wd_note}"
               f"Applicable CREDS: {[c.principal for c in creds] or 'none'}. "
               f"RAG: {(state.get('rag_context') or '')[:800]}. "
               "Use run_offensive_command, whose `command` is a TEMPLATE; start from "
               "the technique's template, adjust flags/paths/wordlists/ports and retry until the "
               "success signal appears or attempts run out. Starting template: "
               + (start or "(use provided tools)") +
               f". Success signal: {tech.success_signal or '(none)'}"
               ". Placeholders {target}{port}{user}{password}{hash}{domain}{share} are filled by the "
               "system — never type a real secret. Report findings via report_finding.")
        agent = build_task_agent(domain, world, ctx, extra_tools=[off_tool])
        query = (f"Run technique {tech.id} on {task['host']}:{port} ({task['service']}). "
                 f"Starting template: {start}")
        _attempts = _tech_attempts()
        try:
            # R6: enough ReAct steps for `_attempts` tool calls AND their reasoning/retries, so the
            # agent summarises instead of dying on the recursion limit (which surfaces the sentinel).
            result = agent.invoke({"messages": [("user", query)]},
                                  config={"recursion_limit": 6 * _attempts + 12})
            raw = result["messages"][-1].content
            # What the tools actually returned (the LLM summary may omit the content read): feeds
            # node_integrate's findings back-stop AND the honest-status signal below. The mandatory
            # bookkeeping tools (scope_check/report_finding/log_audit_event) execute nothing, so
            # their output must not count as a real command's output — otherwise a technique whose
            # agent only logged/reported would be reported 'done' though nothing ran (R10/RF5). A
            # nameless message (test fakes) has name None, so it still counts as real.
            tool_output = "\n".join(str(m.content) for m in result["messages"]
                                    if getattr(m, "type", "") == "tool"
                                    and getattr(m, "name", None) not in _BOOKKEEPING_TOOLS)
            # C2: output from tools OTHER than run_offensive_command (and other than bookkeeping) is a
            # real finding source that must SURVIVE a status downgrade — unlike run_offensive_command's
            # own refusal messages, which are not useful output (hence the blanking below).
            other_output = "\n".join(str(m.content) for m in result["messages"]
                                     if getattr(m, "type", "") == "tool"
                                     and getattr(m, "name", None) not in _BOOKKEEPING_TOOLS
                                     and getattr(m, "name", None) != "run_offensive_command")
            status = "done"
            if isinstance(raw, str) and raw.strip() == _REACT_RECURSION_SENTINEL:
                # The agent ran out of steps before summarising. Never surface LangGraph's control
                # sentinel as the result: summarise what the tools returned (R6). The honest-status
                # derivation below still downgrades to not_executed if nothing actually ran.
                _summ = (tool_output or "").strip()
                raw = ("Agent reached its step limit; tool output so far:\n" + _summ
                       if _summ else _REACT_RECURSION_SENTINEL)
        except Exception as exc:  # noqa: BLE001
            raw = f"{type(exc).__name__}: {exc}"
            tool_output = ""
            other_output = ""
            status = "error"
        # Honest status (R10): the agent returning without raising is NOT proof that a
        # command ran. Derive the report from what run_offensive_command actually did.
        # A builtin technique that used OTHER tools (http_get, …) and got output counts as 'done'
        # ONLY when run_offensive_command was never called (the final else below). If an offensive
        # attempt WAS made but every one was refused or killed, the technique is reported honestly
        # (not_executed/timeout) even when another tool returned content: that content is still kept
        # and reconciled (C2/C2-bis), it just is not proof the technique's own command ran. Then
        # node_integrate records the honest label (loop-safe) instead of a false 'done'. One that
        # ran nothing at all is likewise honest. Mirrors the deterministic path.
        # C2: a downgrade (timeout/not_executed) preserves `other_output` so a finding read by
        # another tool still reaches reconciliation; only run_offensive_command's refusal/kill
        # messages are dropped. The killed command's own partial output is reconciled in-tool.
        if status == "done":
            _statuses = off_state.get("statuses", [])
            if "done" in _statuses:
                pass   # at least one run_offensive_command attempt completed — a real 'done'
            elif off_state.get("netns_block") and not off_state.get("ran"):
                # every executed attempt hit a missing perimeter, nothing ran
                status = "blocked_no_netns"
                raw = "Network perimeter (netns) missing: technique not executed."
                tool_output = ""
            elif "timeout" in _statuses:
                # nothing completed and at least one attempt was killed by its deadline:
                # 'timeout', never 'done' (a timeout sets ran=True, so the netns check misses it).
                _n_to, _n_err = _statuses.count("timeout"), _statuses.count("error")
                status = "timeout"
                raw = ("No attempt completed: " + f"{_n_to} timed out"
                       + (f", {_n_err} errored" if _n_err else "") + ".")
                tool_output = other_output   # C2: killed command's partial output was reconciled in-tool
            elif _statuses or off_state.get("refusals") or not (tool_output or "").strip():
                # offensive attempts only refused/errored, or no command AND no other tool
                # returned anything: nothing ran.
                status = "not_executed"
                raw = _not_executed_detail(off_state)
                tool_output = other_output   # C2: other-tool findings survive; refusal msgs excluded
                if (other_output or "").strip():
                    # C2-bis: the technique's own command did not run, but another tool returned
                    # content that WAS kept and reconciled — say so (size only, never the content)
                    # so the report does not read as "nothing obtained".
                    raw += (f" Content obtained by another tool was kept and reconciled "
                            f"({len(other_output)} chars).")
            # else: run_offensive_command was never called but another tool produced output
            #       (e.g. a builtin web technique via http_get) — a genuine 'done'.
        world.add_evidence({"phase": "execute", "technique": tech.id, "host": task["host"], "raw": raw})
        reports.append({"technique": tech.id, "host": task["host"], "service": task["service"],
                        "port": port, "inputs_fp": inputs_fp, "status": status, "detail": raw,
                        "tool_output": tool_output})
    # Audit trail of the execution (every technique that went through this node, whatever
    # its outcome). Structural fields ONLY — never the rendered command, which carries
    # the credential (it stays in world.json, see README § secrets at rest).
    for r in reports:
        _audit_event("EXEC", f"{r.get('technique', '?')} {r.get('host', '?')}:{r.get('port', 0)}"
                     f"/{r.get('service', '?')} -> {r.get('status', '?')}")
    return {"execution_reports": reports}


def _declined_tools(world: WorldModel) -> set:
    """Tools the operator refused or that failed to install this mission
    (evidence `tool_install_declined`): set aside, never re-offered (A3)."""
    return {e.get("tool", "") for e in world.evidence
            if e.get("kind") == "tool_install_declined" and e.get("tool")}


def _authz_declined_tools(world: WorldModel) -> set:
    """Binaries the operator refused to AUTHORISE this mission (evidence `tool_allow_declined`):
    set aside, never re-offered (A3) — mirrors `_declined_tools` for the authorisation path."""
    return {e.get("tool", "") for e in world.evidence
            if e.get("kind") == "tool_allow_declined" and e.get("tool")}


def _record_install_decisions(world: WorldModel, decisions: dict) -> None:
    """Record each install decision (A2). An `installed` tool is authorised for THIS mission
    (`tool_allowed`, so `_trusted_allow_set(world)` admits it) — installing vaut autoriser. A
    `declined`/`failed` tool is set aside (`tool_install_declined`) so it is not re-offered."""
    for tool, outcome in (decisions or {}).items():
        if not tool:
            continue
        if outcome == "installed":
            world.add_evidence({"kind": "tool_allowed", "tool": tool, "via": "install"})
        elif outcome in ("declined", "failed"):
            world.add_evidence({"kind": "tool_install_declined", "tool": tool})


def _record_authorizations(world: WorldModel, decisions: dict) -> None:
    """Record each tool-authorisation decision (A3). `allowed` -> evidence `tool_allowed(via=prompt)`
    so `_trusted_allow_set(world)` admits it this mission (drive_mission also persists it to the
    allowlist via `allow_writer`); `allow_declined` -> `tool_allow_declined` (set aside, not
    re-offered)."""
    for tool, outcome in (decisions or {}).items():
        if not tool:
            continue
        if outcome == "allowed":
            world.add_evidence({"kind": "tool_allowed", "tool": tool, "via": "prompt"})
        elif outcome == "allow_declined":
            world.add_evidence({"kind": "tool_allow_declined", "tool": tool})


def node_integrate(state: MissionState, config):
    thread_id = config["configurable"]["thread_id"]
    world = get_world(thread_id)
    reports = state.get("execution_reports", [])
    # Record every outcome so the loop never re-spins it (is_tried = any ledger entry):
    # what ran (done/error) or was security-blocked -> "tried"; what never ran (timeout,
    # not_executed, blocked_missing_input) -> its own honest label (B2/B3).
    # A technique blocked on a MISSING TOOL stays replannable (Option Y: install +
    # relaunch) UNLESS the tool can't be auto-installed (invalid package name) or was
    # refused/failed — then it is set aside for the run (`set_aside_tool`) so it stops
    # spinning the loop to the cycle cap (A3). Keyed by (inputs, port).
    declined = _declined_tools(world)
    authz_declined = _authz_declined_tools(world)
    for report in reports:
        status = report.get("status")
        if status == "blocked_missing_tool":
            tool = report.get("tool", "")
            if (not offense.toolinstall.valid_package_name(tool)) or tool in declined:
                world.mark_technique(report["host"], report["service"], report["technique"],
                                     report.get("inputs_fp", ""), status="set_aside_tool",
                                     port=int(report.get("port", 0) or 0))
        elif status == "blocked_tool_not_allowed":
            # A3: a present binary the operator has not authorised. Unauthorisable (deny-listed /
            # invalid / unsafe name) OR already refused this mission -> set aside so it stops
            # spinning the loop; otherwise it stays replannable and is offered at the gate below.
            tool = report.get("tool", "")
            if report.get("deny") or tool in authz_declined:
                world.mark_technique(report["host"], report["service"], report["technique"],
                                     report.get("inputs_fp", ""), status="set_aside_tool",
                                     port=int(report.get("port", 0) or 0))
        elif status in ("done", "error", "blocked_destructive",
                        "blocked_out_of_scope", "blocked_shell_meta"):
            world.mark_technique(report["host"], report["service"], report["technique"],
                                 report.get("inputs_fp", ""), status="tried",
                                 port=int(report.get("port", 0) or 0))
        elif status in ("timeout", "not_executed", "blocked_missing_input"):
            # Attempted this cycle but nothing ran to completion: record it with its HONEST
            # label so the loop does not re-spin it (is_tried = any ledger entry, world_model.py)
            # without claiming 'tried'/'done' (R10 / B2 / B3).
            world.mark_technique(report["host"], report["service"], report["technique"],
                                 report.get("inputs_fp", ""), status=status,
                                 port=int(report.get("port", 0) or 0))
    # R1 back-stop: recovers creds/hosts from raw outputs. A "network perimeter
    # absent" block is not tool output: its message (which cites scope
    # addresses) must not feed the world model.
    added = 0
    for report in reports:
        if report.get("status") == "blocked_no_netns":
            continue
        added += reconcile_evidence(world, report.get("detail", ""))
        if report.get("tool_output"):
            added += reconcile_evidence(world, report["tool_output"])
    # Hosts skipped by the sweep but now suspected alive (mentioned, or flagged by an
    # agent): port scan without discovery (-Pn), so the routing below sees their services.
    pn_ports, pn_workers, _ = _recon_ports(state)

    def _announce_pn(batch):
        # Worst case: every host silent → requested ports, then the full range (1 s timeout).
        probes = len(pn_ports) + (65535 if len(pn_ports) < 65535 else 0)
        minutes = max(1, round(len(batch) * probes / 256 / 60))
        tagged = ", ".join(f"{h} ({_pn_trigger(world, h)})" for h in batch)
        print(f"[MISSION] -Pn scan of {len(batch)} host(s) suspected alive: {tagged} — "
              f"up to ~{minutes} min if they stay silent.")

    pn_scanned, pn_skipped = pn_scan_suspects(
        world, lambda h, p: _port_open(h, p, timeout=1.0), _http_name, log=_vprint,
        ports=pn_ports, workers=pn_workers, announce=_announce_pn)
    pn_services = sum(len(world.hosts[h].services) for h in pn_scanned)
    if pn_scanned:
        tagged = ", ".join(f"{h} ({_pn_trigger(world, h)})" for h in pn_scanned)
        print(f"[MISSION] -Pn scan done: {pn_services} service(s) found.")
        _audit_event("PN_SCAN", f"{tagged}: {pn_services} service(s) found")
    if pn_skipped:
        print(f"[MISSION] -Pn cap ({_MAX_PN_HOSTS}) reached: {len(pn_skipped)} suspected host(s) "
              f"not scanned: {', '.join(pn_skipped)}")
        _audit_event("PN_SKIPPED", f"cap {_MAX_PN_HOSTS}: {', '.join(pn_skipped)}")
    identify_services(world)
    explore_services(world)
    cycle = state.get("cycle", 0) + 1
    summary = (f"Mission (cycle {cycle}): {len(world.in_scope_hosts())} in-scope host(s), "
               f"{len(world.credentials)} credential(s), {len(world.sessions)} session(s), "
               f"{len(world.loot)} loot item(s). +{added} finding(s) recovered from raw text this cycle.")
    if pn_scanned:
        summary += f"\n-Pn: {len(pn_scanned)} suspected host(s) scanned, {pn_services} service(s) found."
    # "Missing tool" escalation (Option Y): lists only the binaries a relaunch would
    # actually unblock — installable (valid package name) AND not already declined/failed.
    # A set-aside tool (invalid package name, or declined) is NOT offered here: its
    # technique is already marked `set_aside_tool` above, so "`apt install` + relaunch"
    # would be a false instruction (apt can't install it, or the operator already refused).
    missing = sorted({t for r in reports
                      if r.get("status") == "blocked_missing_tool"
                      and (t := r.get("tool", ""))
                      and offense.toolinstall.valid_package_name(t)
                      and t not in declined})
    if missing:
        hints = " ; ".join(f"{t} (`sudo apt install -y {t}`)" for t in missing)
        summary += ("\n⚠ Techniques waiting for a missing tool: " + hints +
                    ". Install it/them in the environment (Kali) then relaunch the same mission to unblock them.")
    # Install-on-approval: the validated, not-yet-declined packages this cycle, in
    # first-seen order. The route reads this (it does not re-inspect the world); the
    # interactive gate prompts the operator per package (see install_gate / drive_mission).
    # Design #4: never offer a tool for a technique that would NOT run anyway —
    # a propose-only LLM technique, or an operator/llm technique with no network perimeter.
    declined = _declined_tools(world)
    _netns_missing = any(r.get("status") == "blocked_no_netns" for r in reports)
    pending_installs: List[str] = []
    for r in reports:
        if r.get("status") != "blocked_missing_tool":
            continue
        pb = r.get("provided_by", "")
        if is_propose_only() and pb == "llm":
            continue
        if _netns_missing and pb in ("operator", "llm"):
            continue
        tool = r.get("tool", "")
        if (tool and offense.toolinstall.valid_package_name(tool)
                and tool not in declined and tool not in pending_installs):
            pending_installs.append(tool)
    # Install-on-approval's A3 twin: present binaries the operator has not authorised. Same
    # filters as pending_installs; only a VALID command token (§ 4.4) and a not-yet-refused tool
    # is offered — a deny-listed/invalid/unsafe one is already set aside above, never shown.
    authz_declined = _authz_declined_tools(world)
    pending_authorizations: List[str] = []
    for r in reports:
        if r.get("status") != "blocked_tool_not_allowed" or r.get("deny"):
            continue
        pb = r.get("provided_by", "")
        if is_propose_only() and pb == "llm":
            continue
        if _netns_missing and pb in ("operator", "llm"):
            continue
        tool = r.get("tool", "")
        if (tool and offense.toolinstall.valid_tool_name(tool)
                and tool not in authz_declined and tool not in pending_authorizations):
            pending_authorizations.append(tool)
    # C5 / §4.4: present binaries the operator has not authorised are NOT set aside (invariant 9) —
    # the technique stays replannable. Name them and say how to authorise them, in BOTH modes
    # (mirrors the missing-tool escalation), so a non-interactive run does not end "Exhausted"
    # without telling the operator what to allow. The interactive gate still prompts in addition.
    if pending_authorizations:
        names = " ; ".join(f"`{t}`" for t in pending_authorizations)
        summary += ("\n⚠ Techniques waiting for operator authorisation of a present binary: " + names +
                    ". Authorise it/them: relaunch interactively and approve at the [OUTIL] prompt, or "
                    "add the name to catalog/operator/allowed-tools.txt, then relaunch.")
    # "Network perimeter absent" escalation: same contract as the missing tool —
    # operator/llm techniques are NOT marked (replannable once the namespace
    # is in place), the operator is warned once per cycle.
    netns_blocked = [r for r in reports if r.get("status") == "blocked_no_netns"]
    if netns_blocked:
        summary += (f"\n⚠ {len(netns_blocked)} technique(s) waiting for the network perimeter. "
                    "Network perimeter not in place: run 'sudo python -m offense.netns up' then relaunch.")
    print(f"[MISSION] Integration: {summary}")
    # Persistence every cycle: findings survive a crash/interruption.
    try:
        mission_io.save_world(world, thread_id)
    except Exception as e:  # best-effort persistence: never interrupt the mission
        print(f"[MISSION] warning: persistence failed ({type(e).__name__})")
    return {"cycle": cycle, "final_response": summary, "netns_missing": bool(netns_blocked),
            "pending_installs": pending_installs, "pending_authorizations": pending_authorizations}


def route_after_integrate(state: MissionState) -> Literal["continue", "finish", "install_gate"]:
    """Continue as long as plannable tasks remain on an in-scope host and
    the cycle cap is not reached; otherwise finish (exhaustion/cap)."""
    if state.get("cycle", 0) >= state.get("max_cycles", _default_max_cycles()):
        print("\n[MISSION] Cycle cap reached — done.")
        return "finish"
    if state.get("finished"):
        return "finish"
    thread_id = state.get("thread_id")
    world = _MISSIONS.get(thread_id) if thread_id else None
    if world is not None:
        # We continue ONLY if a truly RUNNABLE task remains. Tasks blocked by a
        # missing tool are flagged but do not spin the loop idle until the
        # cycle cap (see Option Y escalation).
        # Same without the network perimeter: operator/llm techniques are not runnable.
        cat = _effective_catalog(thread_id)
        netns_missing = bool(state.get("netns_missing"))
        tasks = plan_tasks(world, cat)
        if not _runnable_tasks(tasks, cat, netns_missing, world):
            # An installable tool blocks a technique: ask the operator (gate) FIRST.
            # Installed -> the technique runs; refused/failed -> it is set aside at the
            # next integrate. Either way the block is resolved before the author is
            # handed more work. OFF in non-interactive runs.
            if is_install_gate() and (state.get("pending_installs")
                                      or state.get("pending_authorizations")):
                return "install_gate"
            # Catalog exhausted on a service: decide hands over to the LLM author (up
            # to the per-service author-tries cap), unless nothing it would write could
            # run (network perimeter absent). Same test as decide, so this "continue"
            # always buys at least one author attempt.
            if _author_turn(world, cat, tasks, netns_missing):
                return "continue"
            print("\n[MISSION] Exhausted: no runnable in-scope task left — done.")
            return "finish"
    return "continue"


def install_gate(state: MissionState, config):
    """Pure gate node: interrupt the mission with the packages awaiting install AND the present
    binaries awaiting allowlist approval, then (on resume) record the operator's per-item
    decisions. The apt call and the allowlist write live in the REPL (`drive_mission`), NEVER
    here — so re-executing this node on resume replays no side effect. Routes back to `decide`."""
    decisions = interrupt({"installs": state.get("pending_installs", []),
                           "authorizations": state.get("pending_authorizations", [])}) or {}
    if "installs" in decisions or "authorizations" in decisions:
        installs_dec = decisions.get("installs", {}) or {}
        authz_dec = decisions.get("authorizations", {}) or {}
    else:                                       # legacy flat {pkg: status} resume (install-only)
        installs_dec, authz_dec = decisions, {}
    world = _MISSIONS.get(config["configurable"]["thread_id"])
    if world is not None:
        _record_install_decisions(world, installs_dec)
        _record_authorizations(world, authz_dec)
    # Audit (A5): structural ONLY — the package/binary name and the outcome, never argv/secret.
    for pkg, outcome in installs_dec.items():
        if pkg:
            _audit_event("INSTALL", f"{pkg} -> {outcome}")
            if outcome == "installed":
                _audit_event("TOOL_ALLOW", f"{pkg} -> allowed (install)")
    for b, outcome in authz_dec.items():
        if b and outcome == "allowed":
            _audit_event("TOOL_ALLOW", f"{b} -> allowed (prompt)")
    return {}


def _interrupt_payload(result):
    """The pending-install list carried by an interrupted invoke result, else
    None. Reads the `__interrupt__` surface (tuple of Interrupt objects, each
    with `.value`)."""
    if not isinstance(result, dict):
        return None
    interrupts = result.get("__interrupt__")
    if not interrupts:
        return None
    first = interrupts[0]
    return getattr(first, "value", first)


def drive_mission(invoke, config, state, prompt=input,
                  install=offense.toolinstall.install_tool,
                  allow_writer=offense.tool_allowlist.add_allowed_tool):
    """Run a mission to completion, handling install-gate interruptions in the REPL. The gate
    carries two lists. For each PACKAGE to install, ONE combined question — install AND
    authorise; `o`/`oui`/`y`/`yes` installs (status `installed`/`failed`) and, on a real
    `installed`, persists the tool to the allowlist via `allow_writer` (installer vaut
    autoriser, A2); anything else is `declined`. For each present BINARY to authorise, one
    question (`allowed`/`allow_declined`); on `allowed`, persist it too (A3). Then resume the
    SAME invocation with the decisions `{"installs": {...}, "authorizations": {...}}`. The apt
    call, the allowlist write and the operator interaction live here, never in the graph.
    Returns the final (non-interrupted) result."""
    def _ask(question: str) -> str:
        # Spec §4.4: end-of-stream (Ctrl-D) at the gate is a REFUSAL, not a crash — treat EOF as
        # an empty answer, which falls through to the decline branch below.
        try:
            return (prompt(question) or "").strip().lower()
        except EOFError:
            return ""

    result = invoke(state, config)
    while True:
        pending = _interrupt_payload(result)
        if pending is None:
            return result
        if isinstance(pending, dict):
            installs = pending.get("installs", []) or []
            authorizations = pending.get("authorizations", []) or []
        else:                                        # legacy list payload = installs only
            installs, authorizations = list(pending), []
        decisions = {"installs": {}, "authorizations": {}}
        for pkg in installs:
            _audit_event("TOOL_GATE", f"prompt {pkg}")     # A5: structural (package name only)
            answer = _ask(f"[INSTALL] installer '{pkg}' et l'autoriser (ajout a l'allowlist) ? [o/N] ")
            if answer in ("o", "oui", "y", "yes"):
                outcome = install(pkg).get("status", "failed")
                decisions["installs"][pkg] = outcome
                if outcome == "installed":
                    allow_writer(pkg)                # installer vaut autoriser (A2)
            else:
                decisions["installs"][pkg] = "declined"
        for b in authorizations:
            _audit_event("TOOL_GATE", f"prompt {b}")       # A5: structural (binary name only)
            answer = _ask(f"[OUTIL] autoriser '{b}' (ajout a l'allowlist) ? [o/N] ")
            if answer in ("o", "oui", "y", "yes"):
                decisions["authorizations"][b] = "allowed"
                allow_writer(b)                      # autoriser -> persiste dans l'allowlist (A3)
            else:
                decisions["authorizations"][b] = "allow_declined"
        result = invoke(Command(resume=decisions), config)


# --- 6. MASTER GRAPH CONSTRUCTION ------------------------------------------- #
master_workflow = StateGraph(MissionState)

master_workflow.add_node("delegate_pirate", node_delegate_to_pirate)
master_workflow.add_node("delegate_analyst", node_delegate_to_analyst)
master_workflow.add_node("general_response", node_general_response)

master_workflow.add_node("recon", node_recon)
master_workflow.add_node("decide", node_decide)
master_workflow.add_node("execute", node_execute)
master_workflow.add_node("integrate", node_integrate)
master_workflow.add_node("install_gate", install_gate)
master_workflow.add_node("enter", enter_autonomous_mission)

master_workflow.add_conditional_edges(
    START,
    master_supervisor,
    {
        "delegate_pirate": "delegate_pirate",
        "delegate_analyst": "delegate_analyst",
        "autonomous_mission": "enter",
        "general_response": "general_response",
    },
)

# Mission gate: enter → recon (scope OK) or END (fail-closed refusal).
master_workflow.add_conditional_edges(
    "enter",
    route_after_enter,
    {"recon": "recon", "finish": END},
)

# Autonomous mission loop: recon (once) → decide → execute → integrate → route.
master_workflow.add_edge("recon", "decide")
master_workflow.add_edge("decide", "execute")
master_workflow.add_edge("execute", "integrate")
master_workflow.add_conditional_edges(
    "integrate",
    route_after_integrate,
    {"continue": "decide", "finish": END, "install_gate": "install_gate"},
)
# After the operator's install decisions, re-plan on the kept world (never recon):
# the just-installed technique becomes runnable; tried ones are not replanned.
master_workflow.add_edge("install_gate", "decide")

master_workflow.add_edge("delegate_pirate", END)
master_workflow.add_edge("delegate_analyst", END)
master_workflow.add_edge("general_response", END)

memory = MemorySaver()
master_orchestrator = master_workflow.compile(checkpointer=memory)


# --- 7. INTERACTIVE CLI ----------------------------------------------------- #
if __name__ == "__main__":
    print("==================================================")
    print(" 🏴‍☠️  PirateCrew - Stateful orchestrator 🏴‍☠️ ")
    print("==================================================")
    print("Type 'exit' or 'quit' to leave.\n")

    # Authorization scope: fail-closed (scope.txt mandatory for a mission).
    # Loading + the detailed mission gate are finalized in Task 7.
    # Informational display of the scope at startup. The mission gate
    # (enter_autonomous_mission) (re)loads and enforces it, fail-closed.
    try:
        _scope0 = load_scope("scope.txt")
        print(f"[SCOPE] scope.txt: {len(_scope0.networks)} entry(ies). Autonomous missions allowed within this scope.")
    except ScopeError as exc:
        print(f"[SCOPE] scope.txt missing/empty ({exc}). Autonomous missions will be refused.")

    if is_verbose():
        print("[VERBOSE] mode enabled (PIRATECREW_VERBOSE). Type \"verbose\" to toggle.")
    else:
        print("Tip: type \"verbose\" to enable detailed diagnostics (ports/services/tasks).")

    # Install-on-approval gate: active only in an interactive terminal (TTY), so
    # non-interactive runs keep the classic flag-and-finish behaviour.
    set_install_gate(sys.stdin.isatty())
    if is_install_gate():
        print("[INSTALL] install-on-approval gate enabled (type \"install-gate off\" to disable).")

    _last_mission_id, _last_target = None, None

    while True:
        try:
            user_input = input("\nYou > ")
            if user_input.lower() in ["exit", "quit"]:
                print("Closing PirateCrew.")
                break
            if not user_input.strip():
                continue

            # Verbose (diagnostic) mode toggle: "verbose", "verbose on/off".
            _parts = user_input.strip().lower().split()
            if _parts[0] == "verbose":
                if len(_parts) == 1:
                    set_verbose(not is_verbose())
                else:
                    set_verbose(_parts[1] in ("on", "1", "true", "yes", "oui"))
                print(f"[VERBOSE] mode {'enabled' if is_verbose() else 'disabled'}.")
                continue

            # Propose-only (LLM author: propose without executing): "propose-only [on|off]".
            if _parts[0] == "propose-only":
                if len(_parts) == 1:
                    set_propose_only(not is_propose_only())
                else:
                    set_propose_only(_parts[1] in ("on", "1", "true", "yes", "oui"))
                print(f"[PROPOSE-ONLY] mode {'enabled' if is_propose_only() else 'disabled'}.")
                continue

            # Install-on-approval gate toggle: "install-gate [on|off]".
            if _parts[0] == "install-gate":
                if len(_parts) == 1:
                    set_install_gate(not is_install_gate())
                else:
                    set_install_gate(_parts[1] in ("on", "1", "true", "yes", "oui"))
                print(f"[INSTALL] gate {'enabled' if is_install_gate() else 'disabled'}.")
                continue

            # List the sessions of the last mission.
            if _parts[0] == "sessions":
                _w = _MISSIONS.get(_last_mission_id) if _last_mission_id else None
                if _w is None or not _w.sessions:
                    print("[SESSIONS] no sessions.")
                else:
                    for _s in _w.sessions:
                        _state = "authorized" if _s.authorized else "pending"
                        print(f"[SESSIONS] {_s.host} / {_s.channel} — {_state}")
                continue

            # Writing the LLM techniques proposed at the end of a mission to the shared
            # RAG: only on this explicit operator order.
            if _parts[0] == "promote":
                try:
                    _n = promote_pending()
                    print(f"[PROMOTE] {_n} technique(s) added to the RAG." if _n
                          else "[PROMOTE] nothing to promote.")
                except Exception as exc:
                    print(f"[PROMOTE] failed ({type(exc).__name__}) — nothing was added.")
                continue

            _resume = False
            if _parts[0] == "authorize":
                _host = target_from_request(user_input)
                if not _host:
                    print("[AUTHORIZE] usage: authorize <host (IPv4)>")
                    continue
                new_id = (resume_with_authorization(_last_mission_id, _host, _last_target)
                          if _last_mission_id else None)
                if not new_id:
                    print(f"[AUTHORIZE] no pending session to authorize for {_host}.")
                    continue
                print(f"[AUTHORIZE] session(s) of {_host} authorized — resuming the mission.")
                _question = f"Start the post-exploitation resume of {_host} (audit/exploitation of the target)"
                mission_id, target = new_id, _last_target
                user_input = _question
                _resume = True
            else:
                # First IP of the request, otherwise "" = the whole scope.
                target = target_from_request(user_input)
                # Mission identity: one mission_id per run = thread_id.
                mission_id = mission_io.new_mission_id(target or "scope")
            config = {"configurable": {"thread_id": mission_id}}

            initial_state = {
                "question": user_input,
                "resume": _resume,
                "target": target,
                "goal": user_input,
                "thread_id": mission_id,
                "cycle": 0,
                "max_cycles": _default_max_cycles(),
                "discovered_services": [],
                "rag_context": "",
                "planned": [],
                "execution_reports": [],
                "final_response": "",
            }

            _enter_mission_workdir(mission_id)
            result = {}
            try:
                result = drive_mission(master_orchestrator.invoke, config, initial_state)
            finally:
                # Guarantees world.json + report even on Ctrl-C / exception.
                w = _MISSIONS.get(mission_id)
                if w is not None:
                    # Best-effort persistence: a failure never masks the original exception.
                    try:
                        mission_io.save_world(w, mission_id)
                    except Exception as exc:
                        print(f"[MISSION] warning: persistence failed ({type(exc).__name__})")
                    try:
                        report_path = mission_io.save_report(w, mission_id)
                        print(f"\n[MISSION] Report: {report_path}")
                    except Exception as exc:
                        print(f"[MISSION] warning: persistence failed ({type(exc).__name__})")
                    # Learning loop: techniques authored by the LLM are PROPOSED
                    # for the shared RAG, never written automatically — the operator
                    # reviews what would be stored, then types "promote".
                    try:
                        _cands = queue_promotion(mission_id)
                        if _cands:
                            print(f"[MISSION] {len(_cands)} LLM technique(s) proposed for the shared RAG. "
                                  "Review them, then type \"promote\" to add them:")
                            for _c in _cands:
                                print(f"  - {_c}")
                    except Exception as exc:
                        print(f"[MISSION] warning: RAG promotion preparation failed ({type(exc).__name__})")
                # D1: disarm the per-mission work dir — the repository is fully read-only again
                # until the next mission arms its own dir.
                offense.netns.set_mission_workdir(None)
            # Last known MISSION (a turn without a mission does not replace it).
            _last_mission_id, _last_target = _last_mission_after(
                (_last_mission_id, _last_target), mission_id, target)
            print(f"\nPirateCrew >\n{result.get('final_response', 'No response generated.')}")
            # Session gate: surfaces sessions obtained but not authorized.
            _w = _MISSIONS.get(mission_id)
            _pend = _pending_sessions(_w) if _w is not None else []
            if _pend:
                _liste = ", ".join(f"{s.host}/{s.channel}" for s in _pend)
                print(f"⏸ Session(s) awaiting authorization: {_liste} — "
                      f"type \"authorize <host>\" to start post-exploitation.")
        except KeyboardInterrupt:
            print("\nInterrupted. Exiting.")
            break
