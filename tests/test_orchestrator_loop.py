import pytest

from scope import Scope
from state.world_model import WorldModel
from catalog import load_catalog, technique_by_id
from orchestrator import (plan_tasks, route_after_integrate, reconcile_evidence,
                          _parse_services, _task_inputs_fp)
from state.world_model import Credential


def test_plan_tasks_filters_by_requires_and_ledger():
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    wm.add_host("10.10.10.5")
    wm.add_service("10.10.10.5", 445, name="smb")
    cat = load_catalog()
    tasks = plan_tasks(wm, cat)
    assert any(t["service"] == "smb" for t in tasks)          # technique with no requires is proposed
    # a technique requiring a cred does not appear as long as no cred is applicable
    assert all("credential" not in technique_by_id(cat, t["technique_id"]).requires
               for t in tasks)


def test_author_model_configurable_via_env(monkeypatch):
    import orchestrator as o
    monkeypatch.delenv("PIRATECREW_AUTHOR_MODEL", raising=False)
    assert o._author_model_name() == "claude-sonnet-4-6"
    monkeypatch.setenv("PIRATECREW_AUTHOR_MODEL", "claude-opus-4-8")
    assert o._author_model_name() == "claude-opus-4-8"


# --------------------------------------------------------------------------- #
# D1 / Task 6: per-mission work dir armed 0700, non-fatal on failure (P8)
# --------------------------------------------------------------------------- #
def test_enter_mission_workdir_creates_0700_and_arms(tmp_path, monkeypatch):
    import os
    import stat
    import orchestrator
    import offense.netns as netns
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    try:
        orchestrator._enter_mission_workdir("m-1")
        wd = tmp_path / "m-1" / "work"
        assert wd.is_dir()
        assert stat.S_IMODE(os.stat(wd).st_mode) == 0o700
        # The ambient is the bare mission id; the helper rebuilds <repo>/missions/<id>/work
        # itself from its own PROT. Arming a full path would hit the helper's `*/*` refusal.
        assert netns.get_mission_workdir() == "m-1"
    finally:
        netns.set_mission_workdir(None)


def test_enter_mission_workdir_non_fatal_on_oserror(tmp_path, monkeypatch, capsys):
    # P8: if the scratch dir cannot be created, the ambient stays None (repository fully
    # read-only) and the mission continues — never a raised exception.
    import orchestrator
    import offense.netns as netns
    from state import mission_io
    blocker = tmp_path / "blocker"
    blocker.write_text("not a dir")              # mkdir(parents=True) under a FILE → OSError
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", blocker)
    netns.set_mission_workdir("stale")
    try:
        orchestrator._enter_mission_workdir("m-1")
        assert netns.get_mission_workdir() is None
        assert "[MISSION] warning" in capsys.readouterr().out   # F4: the operator is told why
    finally:
        netns.set_mission_workdir(None)


# --------------------------------------------------------------------------- #
# D1 / Task 7: the writable working directory is announced to author and agent (point 8)
# --------------------------------------------------------------------------- #
def test_author_context_mentions_writable_working_directory():
    # F4: the note is added ONLY when a work dir is armed; when the repo is fully read-only
    # (no armed dir), it must be absent so the author is not told of a dir it cannot use.
    import orchestrator
    import offense.netns as netns
    from state.world_model import WorldModel
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    wm.add_service("10.10.10.5", 445, name="smb")
    netns.set_mission_workdir(None)
    try:
        assert "working directory" not in orchestrator._author_context(wm, "smb", allow={"smbclient"})
        netns.set_mission_workdir("m-1")
        assert "working directory" in orchestrator._author_context(wm, "smb", allow={"smbclient"})
    finally:
        netns.set_mission_workdir(None)


def test_react_context_wires_working_directory_note():
    # The ReAct agent context is an inline f-string in node_execute (not independently
    # invokable); assert the shared note names the cwd and is wired in, guarded by the armed state.
    import inspect
    import orchestrator
    assert "working directory" in orchestrator._WORKDIR_NOTE
    src = inspect.getsource(orchestrator.node_execute)
    assert "_WORKDIR_NOTE" in src
    assert "get_mission_workdir" in src          # F4: added only when a work dir is armed


def test_route_finishes_on_cycle_cap():
    assert route_after_integrate({"cycle": 6, "max_cycles": 6}) == "finish"


def test_author_context_rich():
    from orchestrator import _author_context
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 445, name="smb", version="Samba 4.15")
    w.add_service("10.0.0.5", 80, name="http", version="nginx 1.25")
    w.add_credential(Credential(kind="password", principal="CORP\\admin", secret="p@ss"))
    w.mark_technique("10.0.0.5", "smb", "smb-brute", status="tried", port=445)
    w.add_evidence({"phase": "execute", "technique": "smb-brute", "host": "10.0.0.5",
                    "raw": "NT_STATUS_LOGON_FAILURE for admin"})
    ctx = _author_context(w, "smb")
    assert "445" in ctx and "Samba 4.15" in ctx          # version + port of the targeted service
    assert "http" in ctx                                  # neighboring service
    assert "CORP\\admin" in ctx and "p@ss" not in ctx     # principal yes, secret no
    assert "smb-brute" in ctx and "LOGON_FAILURE" in ctx  # failed attempt + result excerpt


def test_author_context_truncates_long_outputs():
    from orchestrator import _author_context
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 445, name="smb")
    w.mark_technique("10.0.0.5", "smb", "t", status="tried", port=445)
    # long but low entropy (spaces) to test truncation, not masking
    w.add_evidence({"phase": "execute", "technique": "t", "host": "10.0.0.5", "raw": "failed " * 1000})
    ctx = _author_context(w, "smb")
    assert "failed failed" in ctx      # start of the excerpt is present
    assert ctx.count("failed") < 60    # truncated (not all 1000 occurrences)


def test_author_context_keeps_the_error_printed_after_a_long_banner():
    # A tool prints its banner first and its error last. The author must see the error:
    # with the head alone, a "file not found" failure looked like a normal run.
    from orchestrator import _author_context
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 445, name="smb")
    w.mark_technique("10.0.0.5", "smb", "t", status="tried", port=445)
    raw = ("TOOL v1.0 starting\n" + "banner line\n" * 100
           + "[ERROR] File for logins not found: /nonexistent/users.txt\n")
    w.add_evidence({"phase": "execute", "technique": "t", "host": "10.0.0.5", "raw": raw})
    ctx = _author_context(w, "smb")
    assert "TOOL v1.0 starting" in ctx                                  # start of the output kept
    assert "File for logins not found: /nonexistent/users.txt" in ctx   # ...and its end
    assert ctx.count("banner line") < 40                                # middle dropped (100 lines)


@pytest.mark.parametrize("evidence, want", [
    ({"kind": "missing_input", "fields": "user"},
     "not executed: required input(s) not available: user"),
    ({"kind": "tool_request", "tool": "some-scanner"},
     "not executed: required tool missing: some-scanner"),
])
def test_author_context_says_why_a_technique_was_not_executed(evidence, want):
    # Blocked before execution (unfillable placeholder, missing tool): nothing ran, so
    # there is no output — the author is told the reason instead of "(no output captured)".
    from orchestrator import _author_context
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 445, name="smb")
    w.mark_technique("10.0.0.5", "smb", "t", status="tried", port=445)
    w.add_evidence({"technique": "t", "host": "10.0.0.5", **evidence})
    ctx = _author_context(w, "smb")
    assert want in ctx
    assert "(no output captured)" not in ctx


def test_author_context_masks_high_entropy_unknown_hash():
    from orchestrator import _author_context
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 445, name="smb")
    w.mark_technique("10.0.0.5", "smb", "dump", status="tried", port=445)
    # unknown NT hash (never reconciled into a Credential) in the raw output
    w.add_evidence({"phase": "execute", "technique": "dump", "host": "10.0.0.5",
                    "raw": "Administrator ::: 31d6cfe0d16ae931b73c59d7e0c089c0 :::"})
    ctx = _author_context(w, "smb")   # no known credential -> entropy-based masking
    assert "31d6cfe0d16ae931b73c59d7e0c089c0" not in ctx
    assert "***" in ctx


def test_author_context_redacts_known_secret():
    from orchestrator import _author_context
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 445, name="smb")
    w.add_credential(Credential(kind="password", principal="admin", secret="Summer2024!"))
    w.mark_technique("10.0.0.5", "smb", "smb-brute", status="tried", port=445)
    w.add_evidence({"phase": "execute", "technique": "smb-brute", "host": "10.0.0.5",
                    "raw": "admin:Summer2024! (valid session)"})
    ctx = _author_context(w, "smb")
    assert "Summer2024!" not in ctx   # known secret redacted from the excerpt sent to the LLM
    assert "***" in ctx               # redaction marker present


def test_author_context_adds_rag_knowledge():
    from orchestrator import _author_context
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 445, name="smb")
    assert "Knowledge" not in _author_context(w, "smb")          # without RAG: unchanged
    ctx = _author_context(w, "smb", extra="Note: enumerate shares over a null session")
    assert "Knowledge" in ctx and "null session" in ctx


class _Doc:
    def __init__(self, text, source=""):
        self.page_content = text
        self.metadata = {"source": source} if source else {}


def test_rag_for_author_queries_the_service_and_bounds_excerpts():
    import orchestrator as o
    queries = []

    def search(query, k):
        queries.append((query, k))
        return [_Doc("A" * 5000), _Doc("smbclient template", source="llm_authored")]
    out = o._rag_for_author("smb", search=search)
    assert "smb" in queries[0][0]
    assert "A" * 500 in out and "A" * 600 not in out                  # bounded excerpt
    assert "smbclient template" in out and "promoted technique" in out   # source flagged


def test_rag_for_author_never_raises():
    import orchestrator as o

    def boom(query, k):
        raise RuntimeError("chroma offline")
    assert o._rag_for_author("smb", search=boom) == ""
    assert o._rag_for_author("smb", search=lambda q, k: []) == ""


def test_node_decide_passes_the_rag_to_the_author(monkeypatch, tmp_path):
    import orchestrator as o
    import offense.catalog_author as author
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 5432, name="postgresql")               # no builtin
    monkeypatch.setattr(o, "get_world", lambda tid: w)
    monkeypatch.setattr(o, "_rag_for_author", lambda svc, search=None: f"NOTE-RAG-{svc}")
    seen = []
    monkeypatch.setattr(author, "author_technique",
                        lambda svc, ctx, invoke, **kw: seen.append((svc, ctx)) or None)
    o.node_decide({"discovered_services": []}, {"configurable": {"thread_id": "t-rag"}})
    assert seen and seen[0][0] == "postgresql" and "NOTE-RAG-postgresql" in seen[0][1]


def test_node_decide_feeds_guardrail_rejections_back_to_the_author(monkeypatch):
    # Turn 1: the author's proposal is rejected by the guardrails. Turn 2: the author's
    # context names that rejection (id + reason), so it does not resubmit it as is.
    import orchestrator as o
    import offense.catalog_author as author
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 5432, name="postgresql")               # no builtin
    monkeypatch.setattr(o, "get_world", lambda tid: w)
    monkeypatch.setattr(o, "_rag_for_author", lambda svc, search=None: "")
    contexts = []

    def fake_author(svc, ctx, invoke, **kw):
        contexts.append(ctx)
        if len(contexts) == 1:
            kw["on_reject"]("pg.bad", "shell metacharacter or destructive action",
                            "psql -h {target} ; rm -rf /")
        return None
    monkeypatch.setattr(author, "author_technique", fake_author)
    cfg = {"configurable": {"thread_id": "t-rej"}}
    o.node_decide({"discovered_services": []}, cfg)
    o.node_decide({"discovered_services": []}, cfg)
    assert "pg.bad" not in contexts[0]                                 # nothing rejected yet
    assert "pg.bad" in contexts[1] and "shell metacharacter" in contexts[1]
    assert "psql -h {target} ; rm -rf /" in contexts[1]                 # what to fix, verbatim


def test_node_decide_records_author_failure_as_evidence(monkeypatch):
    # The author yields nothing for a NON-reject reason (errored call / unreadable output):
    # node_decide records WHY as llm_author_failed evidence, so a broken author model (e.g.
    # a bad id) is visible in world.json instead of only a bare llm_author_attempt.
    import orchestrator as o
    import offense.catalog_author as author
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 5432, name="postgresql")               # no builtin
    monkeypatch.setattr(o, "get_world", lambda tid: w)
    monkeypatch.setattr(o, "_rag_for_author", lambda svc, search=None: "")

    def fake_author(svc, ctx, invoke, **kw):
        fail = kw.get("on_fail")
        if fail:
            fail("author call failed: NotFoundError: model claude-mythos-5-2 not found")
        return None
    monkeypatch.setattr(author, "author_technique", fake_author)
    o.node_decide({"discovered_services": []}, {"configurable": {"thread_id": "t-fail"}})
    fails = [e for e in w.evidence if e.get("kind") == "llm_author_failed"]
    assert fails and fails[0]["service"] == "postgresql"
    assert "NotFoundError" in fails[0]["reason"] and "claude-mythos-5-2" in fails[0]["reason"]


def test_message_text_flattens_message_content():
    # Thinking models return .content as a LIST of blocks, not a string. The author
    # parses JSON text, so the text blocks must be concatenated; a bare string passes
    # through, and a refusal (no blocks) yields "".
    import orchestrator as o
    assert o._message_text("already a string") == "already a string"
    assert o._message_text([{"type": "thinking", "thinking": "..."},
                            {"type": "text", "text": '{"id":"x"}'}]) == '{"id":"x"}'
    assert o._message_text([{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]) == "ab"
    assert o._message_text([]) == ""


def test_node_decide_labels_a_safety_refusal(monkeypatch):
    # A served model that returns empty content with stop_reason=refusal is a safety
    # decline, not malformed JSON: node_decide must say so (and the category), not "[]".
    import orchestrator as o
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 5432, name="postgresql")               # no builtin
    monkeypatch.setattr(o, "get_world", lambda tid: w)
    monkeypatch.setattr(o, "_rag_for_author", lambda svc, search=None: "")

    class _Msg:
        content = []
        response_metadata = {"stop_reason": "refusal", "stop_details": {"category": "cyber"}}

    class _LLM:
        def invoke(self, p):
            return _Msg()
    monkeypatch.setattr(o, "author_llm", _LLM())
    o.node_decide({"discovered_services": []}, {"configurable": {"thread_id": "t-refusal-lbl"}})
    fails = [e for e in w.evidence if e.get("kind") == "llm_author_failed"]
    assert fails and "refusal" in fails[0]["reason"].lower() and "cyber" in fails[0]["reason"]


def test_node_decide_authors_from_list_shaped_content(monkeypatch):
    # A thinking model that ACCEPTS returns [thinking, text] - the author must still
    # parse the technique from the text block (not fail on the list).
    import json
    import orchestrator as o
    import offense.catalog_author as author
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_service("10.0.0.5", 5432, name="postgresql")               # no builtin
    monkeypatch.setattr(o, "get_world", lambda tid: w)
    monkeypatch.setattr(o, "_rag_for_author", lambda svc, search=None: "")
    monkeypatch.setattr(author, "persist_llm_technique", lambda *a, **k: None)
    good = json.dumps({"id": "llm.pg.probe", "name": "PG probe", "domain": "db",
                       "service": "postgresql", "requires": [], "tool": "psql",
                       "command_template": "psql -h {target} -p {port} -l",
                       "success_signal": "List of databases", "opens_session": False})

    class _Msg:
        content = [{"type": "thinking", "thinking": "reasoning"}, {"type": "text", "text": good}]
        response_metadata = {"stop_reason": "end_turn"}

    class _LLM:
        def invoke(self, p):
            return _Msg()
    monkeypatch.setattr(o, "author_llm", _LLM())
    o.node_decide({"discovered_services": []}, {"configurable": {"thread_id": "t-list-content"}})
    authored = [e for e in w.evidence if e.get("kind") == "llm_technique"]
    fails = [e for e in w.evidence if e.get("kind") == "llm_author_failed"]
    assert authored and authored[0]["id"] == "llm.pg.probe" and not fails


def test_reconcile_rejects_scheme_prefix_connection_string():
    # Perforce P4PORT "ssl:{target}:{port}" on a credential-cue line must NOT be harvested
    # as principal=ssl / secret={target (the false credential from scope-20261205-005536).
    import orchestrator as o
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    o.reconcile_evidence(w, "Login requires: p4 -p ssl:{target}:{port} trust")
    assert w.credentials == []


def test_reconcile_rejects_placeholder_secret_for_plain_principal():
    # Independently of the scheme list: any unrendered template placeholder in the
    # secret ({...}) means a template leaked into the text, not a real credential.
    import orchestrator as o
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    o.reconcile_evidence(w, "password hint: svc:{password}")
    assert w.credentials == []


def test_reconcile_still_harvests_a_real_credential():
    # Guardrail must not over-reject: a genuine principal:secret on a cue line is kept.
    import orchestrator as o
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    o.reconcile_evidence(w, "Found credentials in config: admin:Sup3rSecretPw")
    assert any(c.principal == "admin" and c.secret == "Sup3rSecretPw" for c in w.credentials)


def test_node_execute_audits_each_technique(monkeypatch):
    # Every technique going through node_execute leaves an EXEC line (id, host,
    # service, status), WITHOUT the rendered command (which would carry a credential).
    import orchestrator as orch
    import scope as scope_mod
    from pathlib import Path
    _patch_fake_agent(monkeypatch)
    monkeypatch.setattr(orch, "_CATALOG", load_catalog(operator_dir="catalog/__none__"))
    w = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    w.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS["t_exec_audit"] = w
    cfg = {"configurable": {"thread_id": "t_exec_audit"}}
    planned = plan_tasks(w, orch._CATALOG)
    orch.node_execute({"planned": planned, "rag_context": ""}, cfg)
    audit = Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8")
    assert "EXEC" in audit
    assert "smb.port_probe" in audit and "127.0.0.1:445" in audit


def test_node_execute_audit_exec_without_credential(monkeypatch):
    # Operator offensive path: the EXEC line must NOT contain the rendered password.
    import orchestrator as orch
    import scope as scope_mod
    from pathlib import Path
    from catalog.loader import Technique
    from state.world_model import Credential
    tech = Technique(id="op.smb", name="x", domain="ad", service="smb", requires={"credential"},
                     tool="smbclient", command_template="smbclient //{target}/s -U {user}%{password} -c ls",
                     success_signal="ok", provided_by="operator")
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    monkeypatch.setattr(orch.offense.executor, "execute_command",
                        lambda rendered, timeout=120: ("done", "output"))
    w = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    w.add_service("127.0.0.1", 445, name="smb")
    w.add_credential(Credential(kind="password", principal="svc", secret="Zz-Secret-1!"))
    orch._MISSIONS["t_exec_nocred"] = w
    cfg = {"configurable": {"thread_id": "t_exec_nocred"}}
    orch.node_execute({"planned": plan_tasks(w, orch._CATALOG), "rag_context": ""}, cfg)
    audit = Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8")
    exec_lines = [l for l in audit.splitlines() if "| EXEC |" in l]
    assert exec_lines and any("op.smb" in l for l in exec_lines)
    assert all("Zz-Secret-1!" not in l for l in exec_lines)  # never the secret


def test_node_recon_audits_the_scan(monkeypatch):
    # Recon is an action: it must leave a line in audit.log, even if
    # its probes only target in-scope hosts (no scope violation).
    import orchestrator as orch
    import scope as scope_mod
    from pathlib import Path
    _patch_fake_agent(monkeypatch)
    monkeypatch.setattr(orch, "_host_answers", lambda h, p, timeout=1.0: False)
    monkeypatch.setattr(orch, "_icmp_answers", lambda h, timeout=1.0: False)
    monkeypatch.setattr(orch, "_udp_answers", lambda h, p, d, timeout=1.0: False)
    monkeypatch.setattr(orch, "_icmp_available", lambda: True)
    monkeypatch.setattr(orch, "nmap_discover", lambda hosts, tcp_ports, **kw: (set(), None))
    monkeypatch.setattr(orch, "_port_open", lambda h, p, timeout=1.0: False)
    w = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    orch._MISSIONS["t_audit_recon"] = w
    orch.node_recon({"target": "127.0.0.1", "cycle": 0, "question": "", "max_cycles": 6},
                    {"configurable": {"thread_id": "t_audit_recon"}})
    audit = Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8")
    assert "RECON" in audit and "127.0.0.1" in audit


def test_node_decide_audits_the_tasks(monkeypatch):
    # The planning decision is an action: the planned techniques must
    # appear in audit.log.
    import orchestrator as orch
    import scope as scope_mod
    from pathlib import Path
    w = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    w.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS["t_audit_decide"] = w
    orch.node_decide({"discovered_services": []},
                     {"configurable": {"thread_id": "t_audit_decide"}})
    audit = Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8")
    assert "DECIDE" in audit
    assert "smb.port_probe" in audit or "smb.enum_shares" in audit


def test_integrate_captures_raw_evidence():
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    n = reconcile_evidence(wm, "Found creds admin:Password1 on 10.10.10.5")
    assert n >= 1 and any(c.principal == "admin" for c in wm.credentials)


def test_out_of_scope_discovery_not_tasked():
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    wm.add_host("8.8.8.8")  # out-of-scope discovery
    assert "8.8.8.8" not in [t["host"] for t in plan_tasks(wm, load_catalog())]


def test_parse_services_ignores_substrings_and_closed_ports():
    # A version number/netmask must not create a service by substring match,
    # nor must an enumeration of closed ports.
    assert _parse_services("Apache/2.2.15 built 2021") == []        # "2021" != port 21
    assert _parse_services("Netmask 255.255.255.0") == []
    assert _parse_services("Host down. Checked 21,22,80,445 - none open.") == []


def test_parse_services_detects_open_services():
    txt = "PORT   STATE SERVICE\n445/tcp open  microsoft-ds\n80/tcp open http"
    svc = _parse_services(txt)
    assert "smb" in svc and "http" in svc


def test_reconcile_requires_credential_cue():
    # Ordinary 'word:value' prose WITHOUT a credential cue => no false secret.
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    reconcile_evidence(wm, "Server:nginx\nHost:10.10.10.9\nDomain:WORKGROUP")
    assert wm.credentials == []


def test_task_inputs_fp_changes_when_new_cred_discovered():
    # R2: a new applicable credential changes the fingerprint => technique re-opened.
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    wm.add_credential(Credential(kind="password", principal="svcA", secret="a", source="t"))
    fp1 = _task_inputs_fp(wm, "smb", {"credential"})
    wm.add_credential(Credential(kind="password", principal="svcB", secret="b", source="t"))
    fp2 = _task_inputs_fp(wm, "smb", {"credential"})
    assert fp1 and fp2 and fp1 != fp2


def test_task_inputs_fp_empty_without_credential_requirement():
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    assert _task_inputs_fp(wm, "smb", set()) == ""


# --- Milestone 1: port propagation + "missing tool" escalation (Option Y) --- #
def test_plan_task_carries_service_port():
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 8080, name="http")
    http_tasks = [t for t in plan_tasks(wm, load_catalog()) if t["service"] == "http"]
    assert http_tasks and all(t.get("port") == 8080 for t in http_tasks)


def test_technique_available_python_vs_missing_binary(monkeypatch):
    import orchestrator as orch
    cat = load_catalog()
    assert orch.technique_available(technique_by_id(cat, "http.fingerprint")) is True
    monkeypatch.setattr(orch.shutil, "which", lambda b: None)
    assert orch.technique_available(technique_by_id(cat, "smb.enum_shares")) is False


def test_render_template_fills_target_and_port():
    import orchestrator as orch
    assert orch._render_template("x http://{target}:{port}/", "127.0.0.1", 8080) == "x http://127.0.0.1:8080/"
    assert orch._render_template("", "127.0.0.1", 80) == ""


def test_render_template_substitutes_credential_fields():
    import orchestrator as orch
    from state.world_model import Credential
    creds = [Credential(kind="hash", principal="CORP\\admin", secret="aad3b:deadbeef", source="t")]
    out = orch._render_template("evil-winrm -i {target} -u {user} -H {hash}", "127.0.0.1", creds=creds)
    assert out == "evil-winrm -i 127.0.0.1 -u admin -H aad3b:deadbeef"


def test_render_template_domain_from_principal():
    import orchestrator as orch
    from state.world_model import Credential
    creds = [Credential(kind="password", principal="user@corp.local", secret="P@ss", source="t")]
    out = orch._render_template("cmd {user} {domain} {password}", "127.0.0.1", creds=creds)
    assert out == "cmd user corp.local P@ss"


def test_render_template_unknown_placeholder_returns_raw():
    import orchestrator as orch
    # No cred: unknown {user} -> raw template (Project 1 contract unchanged).
    assert orch._render_template("x {user}", "127.0.0.1") == "x {user}"


def _patch_fake_agent(monkeypatch):
    class _Msg:
        content = "OK (fake)"

    class _FakeAgent:
        def invoke(self, _, config=None):
            return {"messages": [_Msg()]}

    monkeypatch.setattr("agents.dynamic_agent.build_task_agent",
                        lambda domain, world=None, mission_context="", **_kw: _FakeAgent())


def test_blocked_missing_tool_escalates_and_not_marked_tried(monkeypatch, tmp_path):
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    _patch_fake_agent(monkeypatch)
    monkeypatch.setattr(orch.shutil, "which", lambda b: None)  # smbclient absent
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS["t_block"] = wm
    cfg = {"configurable": {"thread_id": "t_block"}}
    planned = plan_tasks(wm, orch._CATALOG)
    reports = orch.node_execute({"planned": planned}, cfg)["execution_reports"]
    assert any(r["status"] == "blocked_missing_tool" and r["tool"] == "smbclient" for r in reports)
    out = orch.node_integrate({"planned": planned, "execution_reports": reports, "cycle": 0}, cfg)
    assert "smbclient" in out["final_response"]
    # blocked => NOT marked (replannable after install); executed => marked
    assert wm.is_tried("127.0.0.1", "smb", "smb.enum_shares", inputs_fp="", port=445) is False
    assert wm.is_tried("127.0.0.1", "smb", "smb.port_probe", inputs_fp="", port=445) is True


def test_route_finishes_when_only_blocked_tasks_remain(monkeypatch):
    import orchestrator as orch
    monkeypatch.setattr(orch.shutil, "which", lambda b: None)  # smbclient absent
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    wm.mark_technique("127.0.0.1", "smb", "smb.port_probe", inputs_fp="", port=445)
    orch._MISSIONS["t_route_block"] = wm
    assert route_after_integrate({"cycle": 1, "max_cycles": 6, "thread_id": "t_route_block"}) == "finish"


def test_route_continues_when_runnable_task_remains():
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 80, name="http")
    orch._MISSIONS["t_route_cont"] = wm
    assert route_after_integrate({"cycle": 1, "max_cycles": 6, "thread_id": "t_route_cont"}) == "continue"


def test_route_to_install_gate_only_when_enabled_and_pending(monkeypatch):
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))   # no service: nothing runnable/authorable
    orch._MISSIONS["t_rg"] = wm
    base = {"cycle": 1, "max_cycles": 10, "thread_id": "t_rg", "pending_installs": ["ncat"]}
    monkeypatch.setattr(orch, "_INSTALL_GATE", False)
    assert route_after_integrate(dict(base)) == "finish"        # gate OFF -> classic behaviour
    monkeypatch.setattr(orch, "_INSTALL_GATE", True)
    assert route_after_integrate(dict(base)) == "install_gate"
    assert route_after_integrate({**base, "pending_installs": []}) == "finish"


def test_route_cap_beats_install_gate(monkeypatch):
    import orchestrator as orch
    monkeypatch.setattr(orch, "_INSTALL_GATE", True)
    assert route_after_integrate(
        {"cycle": 10, "max_cycles": 10, "thread_id": "t_cap", "pending_installs": ["ncat"]}) == "finish"


def test_record_install_decisions_excludes_declined_and_failed():
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    orch._record_install_decisions(wm, {"ncat": "declined", "smbclient": "failed", "nmap": "installed"})
    assert orch._declined_tools(wm) == {"ncat", "smbclient"}     # "installed" not set aside


def test_drive_mission_prompts_installs_and_resumes():
    import orchestrator as orch
    from langgraph.types import Command
    seq = [
        {"__interrupt__": [type("I", (), {"value": ["ncat", "smbclient"]})()]},
        {"final_response": "done"},
    ]
    resumed = {}

    def invoke(arg, config):
        if isinstance(arg, Command):
            resumed["val"] = arg.resume
            return seq[1]
        return seq[0]

    installed = []

    def install(pkg):
        installed.append(pkg)
        return {"status": "installed" if pkg == "ncat" else "failed"}

    answers = iter(["o", "n"])                       # ncat: yes(installed) ; smbclient: no(declined)
    out = orch.drive_mission(invoke, {"configurable": {"thread_id": "t"}},
                             {"question": "scope"}, prompt=lambda *_: next(answers), install=install)
    assert out == {"final_response": "done"}
    assert installed == ["ncat"]                     # a refusal never installs
    assert resumed["val"]["installs"] == {"ncat": "installed", "smbclient": "declined"}


def _install_seq(pending):
    from langgraph.types import Command
    seq = [{"__interrupt__": [type("I", (), {"value": list(pending)})()]},
           {"final_response": "done"}]

    def invoke(arg, config):
        return seq[1] if isinstance(arg, Command) else seq[0]
    return invoke


def test_install_decision_records_tool_allowed():
    # A2: an accepted install authorises the tool (evidence tool_allowed); a refusal/failure
    # is set aside (tool_install_declined), never authorised.
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    orch._record_install_decisions(wm, {"gobuster": "installed", "nikto": "declined",
                                         "ffuf": "failed"})
    kinds = {(e.get("kind"), e.get("tool")) for e in wm.evidence}
    assert ("tool_allowed", "gobuster") in kinds
    assert ("tool_install_declined", "nikto") in kinds and ("tool_install_declined", "ffuf") in kinds
    assert ("tool_allowed", "nikto") not in kinds and ("tool_allowed", "ffuf") not in kinds


def test_drive_mission_persists_allowlist_on_install():
    # A2: accepting an install also persists the tool to the allowlist (installer vaut
    # autoriser). The injected writer is called for 'installed' ONLY — never for a failed
    # install nor a refusal — so a second question is never needed.
    import orchestrator as orch
    invoke = _install_seq(["ncat", "smbclient"])
    written = []
    answers = iter(["o", "o"])                       # both accepted; ncat installs, smbclient fails
    orch.drive_mission(invoke, {"configurable": {"thread_id": "t"}}, {"q": "x"},
                       prompt=lambda *_: next(answers),
                       install=lambda p: {"status": "installed" if p == "ncat" else "failed"},
                       allow_writer=written.append)
    assert written == ["ncat"]


def test_install_prompt_wording():
    # A2: one combined question — installing AND authorising — never two.
    import orchestrator as orch
    invoke = _install_seq(["ncat"])
    seen = []

    def prompt(text):
        seen.append(text)
        return "n"                                   # decline (no install, no write)
    orch.drive_mission(invoke, {"configurable": {"thread_id": "t"}}, {"q": "x"},
                       prompt=prompt, install=lambda p: {"status": "installed"})
    assert seen and "installer" in seen[0].lower() and "autoriser" in seen[0].lower()


def test_end_to_end_install_gate_single_recon_no_reexec(monkeypatch, tmp_path):
    """A1 proof: one invocation absorbs a missing-tool block via the install gate.
    recon runs exactly once (the reprise routes to decide, never recon); the
    blocked technique runs once after install; the mission terminates. Reuses the
    REAL node_execute / node_integrate / route_after_integrate / install_gate /
    drive_mission in a minimal graph wired like the real mission loop."""
    import orchestrator as orch
    from state import mission_io
    from langgraph.graph import StateGraph, START, END
    from langgraph.checkpoint.memory import MemorySaver
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    _patch_fake_agent(monkeypatch)
    monkeypatch.setattr(orch, "_INSTALL_GATE", True)   # gate on regardless of TTY (auto-reset)

    installed = set()

    def fake_available(tech):
        tool = (getattr(tech, "tool", "") or "").strip()
        return True if (not tool or tool in orch.PYTHON_TOOLS) else tool in installed
    monkeypatch.setattr(orch, "technique_available", fake_available)

    tid = "t_e2e_install"
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    orch._MISSIONS[tid] = wm

    recon_calls = [0]

    def recon(state, config):
        recon_calls[0] += 1
        wm.add_service("127.0.0.1", 445, name="smb")   # smb.enum_shares needs smbclient
        return {"cycle": 0}

    def decide(state, config):                          # deterministic: no LLM author / RAG
        return {"planned": orch.plan_tasks(wm, orch._CATALOG)}

    exec_runs = {}
    real_execute = orch.node_execute

    def counting_execute(state, config):                # count each dispatch per technique
        out = real_execute(state, config)
        for r in out.get("execution_reports", []):
            # blocked_missing_tool is the one status that re-dispatches (install + relaunch);
            # every other outcome (done/error/not_executed/…) is one real pass through execute.
            if r.get("status") != "blocked_missing_tool":
                k = (r["host"], r["service"], r["technique"], r.get("inputs_fp", ""), r.get("port"))
                exec_runs[k] = exec_runs.get(k, 0) + 1
        return out

    g = StateGraph(orch.MissionState)
    g.add_node("recon", recon)
    g.add_node("decide", decide)
    g.add_node("execute", counting_execute)
    g.add_node("integrate", orch.node_integrate)
    g.add_node("install_gate", orch.install_gate)
    g.add_edge(START, "recon")
    g.add_edge("recon", "decide")
    g.add_edge("decide", "execute")
    g.add_edge("execute", "integrate")
    g.add_conditional_edges("integrate", orch.route_after_integrate,
                            {"continue": "decide", "finish": END, "install_gate": "install_gate"})
    g.add_edge("install_gate", "decide")
    app = g.compile(checkpointer=MemorySaver())

    config = {"configurable": {"thread_id": tid}}
    out = orch.drive_mission(
        app.invoke, config,
        {"cycle": 0, "thread_id": tid, "max_cycles": 2, "planned": [], "execution_reports": []},
        prompt=lambda *_: "o",
        install=lambda pkg: (installed.add(pkg), {"status": "installed"})[1])

    assert recon_calls[0] == 1                           # recon ran once despite the reprise
    assert "smbclient" in installed                      # the gate installed it on approval
    assert wm.is_tried("127.0.0.1", "smb", "smb.enum_shares", inputs_fp="", port=445) is True
    assert exec_runs and all(v == 1 for v in exec_runs.values())  # A1: no technique executed twice
    assert isinstance(out, dict)                         # terminated (no hang / no infinite loop)


def test_integrate_publishes_validated_pending_installs(monkeypatch, tmp_path):
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    _patch_fake_agent(monkeypatch)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    wm.add_evidence({"kind": "tool_install_declined", "tool": "smbclient"})
    orch._MISSIONS["t_pending"] = wm
    cfg = {"configurable": {"thread_id": "t_pending"}}
    base = {"host": "127.0.0.1", "service": "smb", "port": 445, "inputs_fp": ""}
    reports = [
        {"status": "blocked_missing_tool", "tool": "ncat", "technique": "t1", **base},
        {"status": "blocked_missing_tool", "tool": "ncat", "technique": "t1", **base},   # dup
        {"status": "blocked_missing_tool", "tool": "smbclient", "technique": "t2", **base},  # declined
        {"status": "blocked_missing_tool", "tool": "a;b", "technique": "t3", **base},     # invalid
        {"status": "done", "tool": "", "technique": "smb.port_probe", **base},
    ]
    out = orch.node_integrate({"execution_reports": reports, "cycle": 0}, cfg)
    assert out["pending_installs"] == ["ncat"]   # deduped; "smbclient" set aside; "a;b" invalid


def test_pending_installs_skips_propose_only_and_netns(monkeypatch, tmp_path):
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    _patch_fake_agent(monkeypatch)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS["t_pend_filter"] = wm
    cfg = {"configurable": {"thread_id": "t_pend_filter"}}
    monkeypatch.setattr(orch, "_PROPOSE_ONLY", True)             # propose-only ON (auto-reset)
    base = {"host": "127.0.0.1", "service": "smb", "port": 445, "inputs_fp": "", "technique": "t"}
    reports = [
        {"status": "blocked_missing_tool", "tool": "hydra", "provided_by": "llm", **base},       # propose-only llm -> skip
        {"status": "blocked_missing_tool", "tool": "medusa", "provided_by": "operator", **base},  # operator + netns -> skip
        {"status": "blocked_missing_tool", "tool": "ncat", "provided_by": "builtin", **base},     # builtin -> kept
        {"status": "blocked_no_netns", "detail": "", **base},                                     # -> netns_missing
    ]
    out = orch.node_integrate({"execution_reports": reports, "cycle": 0}, cfg)
    assert out["pending_installs"] == ["ncat"]   # a technique that won't run anyway is never offered (design #4)


def test_start_mission_reuses_worldmodel_on_same_thread():
    import orchestrator as orch
    sc = Scope.from_lines(["127.0.0.1/32"])
    w1 = orch.start_mission("t_reuse", sc)
    w1.mark_technique("127.0.0.1", "smb", "smb.port_probe", inputs_fp="", port=445)
    w2 = orch.start_mission("t_reuse", sc)
    assert w2 is w1 and w2.is_tried("127.0.0.1", "smb", "smb.port_probe", inputs_fp="", port=445) is True
    assert orch.start_mission("t_other_thread", sc) is not w1


def test_requested_ports_host_port():
    from orchestrator import requested_ports
    assert requested_ports("run an analysis on 127.0.0.1:8980") == [8980]


def test_requested_ports_word_port():
    from orchestrator import requested_ports
    assert requested_ports("check port 8980") == [8980]


def test_requested_ports_none():
    from orchestrator import requested_ports
    assert requested_ports("analyze the whole authorized scope") == []


def test_requested_ports_out_of_range():
    from orchestrator import requested_ports
    assert requested_ports("port 99999") == []


def _services_named(wm, host, port):
    return [s.name for h in wm.in_scope_hosts() if h.ip == host
            for s in h.services if s.port == port]


def test_discover_services_fingerprint_names_unusual_port():
    from orchestrator import discover_services
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    n = discover_services(wm, ["127.0.0.1"], [80, 8980],
                          probe=lambda h, p: p == 8980,
                          fingerprint=lambda h, p: "http")
    assert n == 1
    assert _services_named(wm, "127.0.0.1", 8980) == ["http"]


def test_discover_services_known_port_uses_mapping():
    from orchestrator import discover_services
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    discover_services(wm, ["127.0.0.1"], [80, 8980], probe=lambda h, p: p == 80)
    assert _services_named(wm, "127.0.0.1", 80) == ["http"]


def test_discover_services_nothing_open():
    from orchestrator import discover_services
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    n = discover_services(wm, ["127.0.0.1"], [80, 8980], probe=lambda h, p: False)
    assert n == 0
    assert [s for h in wm.in_scope_hosts() for s in h.services] == []


def test_reconcile_credential_on_line_after_cue():
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    reconcile_evidence(wm, "Cred for DC :\nDamulsan:AAJJAQBenough1728!")
    assert any(c.principal == "Damulsan" and c.secret == "AAJJAQBenough1728!"
               for c in wm.credentials)


def test_reconcile_no_cue_word_adds_no_credential():
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    reconcile_evidence(wm, "Server:nginx\nHost:10.0.0.1")
    assert len(wm.credentials) == 0


def test_reconcile_ignores_header_like_value_near_cue():
    # A compact "Key:value" header inside a cue's window must NOT
    # become a false credential (anti-fabrication guard, see "Server:nginx").
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    reconcile_evidence(wm, "Password policy:\nServer:nginx")
    assert len(wm.credentials) == 0


def _creds(text):
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    reconcile_evidence(wm, text)
    return {(c.principal, c.secret) for c in wm.credentials}


def test_reconcile_key_value_french():
    # "key = value" configuration file with French key names: neighboring identifier + password.
    assert _creds("[sauvegarde]\nutilisateur = svc-sauvegarde\nmot_de_passe = Lab-Fictif-2026!") \
        == {("svc-sauvegarde", "Lab-Fictif-2026!")}


def test_reconcile_key_value_env_yaml_json():
    assert _creds('DB_USER=app\nDB_PASSWORD="s3cret!"') == {("app", "s3cret!")}
    assert _creds("db:\n  username: alice\n  password: 'Wond3rland'") == {("alice", "Wond3rland")}
    assert _creds('{\n  "login": "bob",\n  "passwd": "B0bPass!",\n}') == {("bob", "B0bPass!")}


def test_reconcile_key_value_without_identifier_or_dummy_value():
    assert _creds("password = hunter2") == set()                      # no neighboring identifier
    assert _creds("user = admin\npassword = ${DB_PASS}") == set()     # variable, not a secret
    assert _creds("user = admin\npassword = ********") == set()       # masked
    assert _creds("user = admin\npassword =") == set()                # empty
    assert _creds("user = admin\n\n\n\n\npassword = hunter2") == set()  # too far apart


def test_reconcile_key_name_never_mistaken_for_an_identifier():
    # "password:hunter2" on a cue line: the principal would be "password".
    assert _creds("password:hunter2") == set()


def test_reconcile_french_cue_for_the_identifier_secret_form():
    assert _creds("Identifiants du serveur :\nbob:Sup3rSecret") == {("bob", "Sup3rSecret")}


def test_node_integrate_reads_tool_outputs_not_only_the_summary(monkeypatch, tmp_path):
    # Agent path (builtin): the LLM summary does not copy the file read, but the
    # tool output contains it — the back-stop must see it.
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)

    class _Tool:
        type = "tool"
        content = "HTTP 200\n[site]\nutilisateur = svc-x\nmot_de_passe = Xy-Fictif-99!"

    class _Final:
        type = "ai"
        content = "I read the backup file."

    class _Agent:
        def invoke(self, _, config=None):
            return {"messages": [_Tool(), _Final()]}
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent",
                        lambda domain, world=None, mission_context="", **_kw: _Agent())
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    wm.add_service("10.10.10.5", 80, name="http")
    orch._MISSIONS["t_tool_out"] = wm
    cfg = {"configurable": {"thread_id": "t_tool_out"}}
    planned = [t for t in plan_tasks(wm, orch._CATALOG) if t["technique_id"] == "http.get"]
    reports = orch.node_execute({"planned": planned, "rag_context": ""}, cfg)["execution_reports"]
    orch.node_integrate({"planned": planned, "execution_reports": reports, "cycle": 0}, cfg)
    assert any(c.principal == "svc-x" and c.secret == "Xy-Fictif-99!" for c in wm.credentials)


def test_discover_services_logs_each_open_port():
    # Verbose mode: a `log` callback receives one line per open port (and none
    # for closed ports), with the host, the port and the detected service.
    from orchestrator import discover_services
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    msgs = []
    discover_services(wm, ["127.0.0.1"], [80, 8980],
                      probe=lambda h, p: p == 8980,
                      fingerprint=lambda h, p: "http",
                      log=msgs.append)
    assert len(msgs) == 1
    assert "8980" in msgs[0] and "http" in msgs[0]


def test_vprint_respects_verbose_flag(capsys):
    # _vprint only prints when verbose mode is on; set_verbose toggles it.
    import orchestrator as orch
    orch.set_verbose(False)
    orch._vprint("hidden")
    assert capsys.readouterr().out == ""
    orch.set_verbose(True)
    orch._vprint("visible")
    assert "visible" in capsys.readouterr().out
    orch.set_verbose(False)  # restore the global state


def test_wants_full_scan_detects_phrases():
    # Recognizes an intent to sweep the FULL range; ignores an explicit port or the
    # mere word "tout" (scope) without "ports". The French phrasings are intentional:
    # the detection regex matches French requests.
    from orchestrator import wants_full_scan
    assert wants_full_scan("scanne tous les ports") is True
    assert wants_full_scan("fais un scan complet de 127.0.0.1") is True
    assert wants_full_scan("attaque 127.0.0.1:8980") is False
    assert wants_full_scan("analyse tout le périmètre autorisé") is False


def test_discover_services_parallel_finds_open_ports():
    # Parallel probing (workers>1): finds the same open ports, deterministic
    # result, sequential registration in the WorldModel.
    from orchestrator import discover_services
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    opened = {22, 8980}
    n = discover_services(wm, ["127.0.0.1"], [22, 80, 8980],
                          probe=lambda h, p: p in opened,
                          workers=4)
    assert n == 2
    ports_found = sorted(s.port for h in wm.in_scope_hosts() for s in h.services)
    assert ports_found == [22, 8980]


def test_autonomous_discovery_escalates_on_empty_host():
    from orchestrator import autonomous_discovery
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    # nothing on the default ports; one service on a high non-default port
    probe = lambda h, p: p == 50000
    n = autonomous_discovery(wm, ["127.0.0.1"], [80, 443], probe=probe,
                             fingerprint=lambda h, p: "http")
    assert n == 1
    assert any(s.port == 50000 and s.name == "http"
               for h in wm.in_scope_hosts() for s in h.services)


def test_autonomous_discovery_no_escalation_when_service_found():
    from orchestrator import autonomous_discovery
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    probe = lambda h, p: p in (80, 50000)   # 80 is in the defaults
    autonomous_discovery(wm, ["127.0.0.1"], [80], probe=probe)
    ports = sorted(s.port for h in wm.in_scope_hosts() for s in h.services)
    assert ports == [80]  # no escalation → 50000 never probed/registered


def test_node_integrate_persists_world_each_cycle(tmp_path, monkeypatch):
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    sc = Scope.from_lines(["127.0.0.1/32"])
    orch.start_mission("mX", sc)
    state = {"execution_reports": [], "cycle": 0, "thread_id": "mX"}
    orch.node_integrate(state, {"configurable": {"thread_id": "mX"}})
    assert (tmp_path / "mX" / "world.json").exists()


def test_requires_session_needs_authorized_session():
    import orchestrator as orch
    from state.world_model import Session
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_session(Session(host="127.0.0.1", channel="evil-winrm", authorized=False))
    assert orch._requires_satisfied(wm, "127.0.0.1", "smb", {"session"}) is False
    assert orch.authorize_sessions(wm, "127.0.0.1") == 1
    assert orch._requires_satisfied(wm, "127.0.0.1", "smb", {"session"}) is True


def test_authorize_sessions_counts_only_unauthorized_alive():
    import orchestrator as orch
    from state.world_model import Session
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_session(Session(host="127.0.0.1", channel="ssh", authorized=True))
    wm.add_session(Session(host="127.0.0.1", channel="x", alive=False))
    assert orch.authorize_sessions(wm, "127.0.0.1") == 0


def test_node_execute_runs_operator_technique_deterministically(monkeypatch, tmp_path):
    import orchestrator as orch
    from state import mission_io
    from catalog.loader import Technique
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    # agent = tripwire: an `operator` technique is deterministic (llm/builtin use the agent)
    def _boom(*a, **k): raise AssertionError("the agent must not execute an offensive technique")
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _boom)
    tech = Technique(id="op.win", name="n", domain="ad", service="smb", requires=set(),
                     tool="crackmapexec", command_template="crackmapexec smb {target} -u {user} -H {hash}",
                     success_signal="Pwn3d", provided_by="operator", opens_session=True)
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda rendered, **kw: ("done", "STATUS ... (Pwn3d!) ..."))
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    wm.add_credential(Credential(kind="hash", principal="admin", secret="h", source="t"))
    orch._MISSIONS["t_off"] = wm
    cfg = {"configurable": {"thread_id": "t_off"}}
    planned = plan_tasks(wm, orch._CATALOG)
    reports = orch.node_execute({"planned": planned, "rag_context": ""}, cfg)["execution_reports"]
    assert any(r["status"] == "done" and r["technique"] == "op.win" for r in reports)
    assert any(s.host == "127.0.0.1" and s.authorized is False for s in wm.sessions)


def test_propose_only_skips_llm_execution(monkeypatch, tmp_path):
    import orchestrator as orch
    from state import mission_io
    from catalog.loader import Technique
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not execute")))
    tech = Technique(id="llm.x", name="n", domain="ad", service="smb", requires=set(),
                     tool="cme", command_template="cme smb {target}", success_signal="ok",
                     provided_by="llm")
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    orch.set_propose_only(True)
    try:
        wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
        wm.add_service("127.0.0.1", 445, name="smb"); orch._MISSIONS["t_po"] = wm
        cfg = {"configurable": {"thread_id": "t_po"}}
        reports = orch.node_execute({"planned": plan_tasks(wm, orch._CATALOG), "rag_context": ""}, cfg)["execution_reports"]
        assert any(r["status"] == "proposed_awaiting_operator" for r in reports)
    finally:
        orch.set_propose_only(False)


def test_dry_services_detects_service_without_technique():
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 9999, name="exotic")   # no builtin for "exotic"
    assert "exotic" in orch._dry_services(wm, orch._CATALOG, planned=[])
    wm.add_service("127.0.0.1", 445, name="smb")        # smb has builtins
    assert "smb" not in orch._dry_services(wm, orch._CATALOG, planned=plan_tasks(wm, orch._CATALOG))


def test_node_execute_skips_unfillable_placeholder_without_executing(monkeypatch, tmp_path):
    # A template with an unfillable placeholder ({share} with no value) MUST NOT
    # run raw: we report blocked_missing_input, the executor is never called.
    import orchestrator as orch
    from state import mission_io
    from catalog.loader import Technique
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("must not execute an unrendered template")))
    tech = Technique(id="llm.share", name="n", domain="ad", service="smb", requires=set(),
                     tool="smbclient", command_template="smbclient //{target}/{share} -U {user}",
                     success_signal="ok", provided_by="llm")
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    wm.add_credential(Credential(kind="password", principal="admin", secret="x", source="t"))
    orch._MISSIONS["t_share"] = wm
    cfg = {"configurable": {"thread_id": "t_share"}}
    planned = plan_tasks(wm, orch._CATALOG)
    reports = orch.node_execute({"planned": planned, "rag_context": ""}, cfg)["execution_reports"]
    r = next(r for r in reports if r["technique"] == "llm.share")
    assert r["status"] == "blocked_missing_input" and "share" in r["detail"]


def test_node_execute_blocks_out_of_scope_literal_ip(monkeypatch, tmp_path):
    # A LITERAL out-of-scope host in the template (operator/LLM) is blocked BEFORE
    # execution (check on the template), the executor is never called.
    import orchestrator as orch
    from state import mission_io
    from catalog.loader import Technique
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("must not execute an out-of-scope technique")))
    tech = Technique(id="op.x", name="n", domain="network", service="smb", requires=set(),
                     tool="nmap", command_template="nmap -sV {target} 10.0.0.9",
                     success_signal="open", provided_by="operator")
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS["t_oos"] = wm
    cfg = {"configurable": {"thread_id": "t_oos"}}
    planned = plan_tasks(wm, orch._CATALOG)
    reports = orch.node_execute({"planned": planned, "rag_context": ""}, cfg)["execution_reports"]
    r = next(r for r in reports if r["technique"] == "op.x")
    assert r["status"] == "blocked_out_of_scope" and "10.0.0.9" in r["detail"]


def test_node_execute_blocks_out_of_scope_hostname_resolving(monkeypatch, tmp_path):
    # A literal HOST NAME is resolved then checked at execution time ("resolve + report" model).
    import orchestrator as orch
    import scope
    from state import mission_io
    from catalog.loader import Technique
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    monkeypatch.setattr(scope.socket, "gethostbyname",
                        lambda n: "203.0.113.9" if n == "evil.example.com" else (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not execute")))
    tech = Technique(id="op.h", name="n", domain="network", service="smb", requires=set(),
                     tool="nmap", command_template="nmap -sV {target} evil.example.com",
                     success_signal="open", provided_by="operator")
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    wm = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    wm.add_service("10.0.0.5", 445, name="smb")
    orch._MISSIONS["t_h"] = wm
    cfg = {"configurable": {"thread_id": "t_h"}}
    reports = orch.node_execute({"planned": plan_tasks(wm, orch._CATALOG), "rag_context": ""},
                                cfg)["execution_reports"]
    r = next(r for r in reports if r["technique"] == "op.h")
    assert r["status"] == "blocked_out_of_scope" and "evil.example.com" in r["detail"]


def test_node_integrate_marks_missing_input_with_its_own_label(monkeypatch, tmp_path):
    # blocked_missing_input is loop-safe (is_tried = any ledger entry: no infinite replanning)
    # but recorded with its OWN honest label, never 'tried' — the technique never ran (B3).
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS["t_mi"] = wm
    cfg = {"configurable": {"thread_id": "t_mi"}}
    reports = [{"technique": "llm.share", "host": "127.0.0.1", "service": "smb", "port": 445,
                "inputs_fp": "", "status": "blocked_missing_input", "detail": "missing {share}"}]
    orch.node_integrate({"planned": [], "execution_reports": reports, "cycle": 0}, cfg)
    assert wm.is_tried("127.0.0.1", "smb", "llm.share", inputs_fp="", port=445) is True
    assert wm.technique_ledger[("127.0.0.1", "smb", "llm.share", "", 445)] == "blocked_missing_input"


def test_timeout_and_not_executed_keep_own_ledger_label(monkeypatch, tmp_path):
    # An agent technique that only timed out, or never ran, is loop-safe but labeled with its
    # own honest status (not 'tried'/'done'), so the ledger and the report tell the truth (B3).
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS["t_lbl"] = wm
    cfg = {"configurable": {"thread_id": "t_lbl"}}
    reports = [
        {"technique": "a.timeout", "host": "127.0.0.1", "service": "smb", "port": 445,
         "inputs_fp": "", "status": "timeout", "detail": "no attempt completed"},
        {"technique": "a.none", "host": "127.0.0.1", "service": "smb", "port": 445,
         "inputs_fp": "", "status": "not_executed", "detail": "no command was launched"},
    ]
    orch.node_integrate({"planned": [], "execution_reports": reports, "cycle": 0}, cfg)
    assert wm.technique_ledger[("127.0.0.1", "smb", "a.timeout", "", 445)] == "timeout"
    assert wm.technique_ledger[("127.0.0.1", "smb", "a.none", "", 445)] == "not_executed"
    assert wm.is_tried("127.0.0.1", "smb", "a.timeout", "", 445) is True
    assert wm.is_tried("127.0.0.1", "smb", "a.none", "", 445) is True


def test_blocked_no_netns_escalates_and_is_not_marked_tried(monkeypatch, tmp_path):
    # Network perimeter absent: the technique is NOT burned (replannable after
    # `offense.netns up`), the operator is warned, and the error message — which cites
    # addresses — does not feed the world model.
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    wm = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    wm.add_service("10.0.0.5", 445, name="smb")
    orch._MISSIONS["t_nn"] = wm
    cfg = {"configurable": {"thread_id": "t_nn"}}
    reports = [{"technique": "op.n", "host": "10.0.0.5", "service": "smb", "port": 445,
                "inputs_fp": "", "status": "blocked_no_netns",
                "detail": "The installed network perimeter (10.0.0.77) does not match"}]
    out = orch.node_integrate({"planned": [], "execution_reports": reports, "cycle": 0}, cfg)
    assert wm.is_tried("10.0.0.5", "smb", "op.n", inputs_fp="", port=445) is False
    assert out["netns_missing"] is True
    assert "sudo python -m offense.netns up" in out["final_response"]
    assert "10.0.0.77" not in wm.hosts


def test_no_netns_through_node_execute_then_integrate(monkeypatch, tmp_path):
    # Same contract, end to end: the executor's status goes through node_execute
    # as is, and node_integrate does not burn the technique.
    import orchestrator as orch
    from state import mission_io
    from catalog.loader import Technique
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda rendered, **kw: ("blocked_no_netns", "namespace missing"))
    tech = Technique(id="op.n", name="n", domain="network", service="smb", requires=set(),
                     tool="nmap", command_template="nmap -sV {target}",
                     success_signal="open", provided_by="operator")
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS["t_nn3"] = wm
    cfg = {"configurable": {"thread_id": "t_nn3"}}
    planned = plan_tasks(wm, orch._CATALOG)
    reports = orch.node_execute({"planned": planned, "rag_context": ""}, cfg)["execution_reports"]
    assert [r["status"] for r in reports if r["technique"] == "op.n"] == ["blocked_no_netns"]
    out = orch.node_integrate({"planned": planned, "execution_reports": reports, "cycle": 0}, cfg)
    assert out["netns_missing"] is True
    assert wm.is_tried("127.0.0.1", "smb", "op.n", inputs_fp="", port=445) is False
    assert plan_tasks(wm, orch._CATALOG)          # still replannable after `up`


def test_node_integrate_clears_netns_missing_when_nothing_blocked(monkeypatch, tmp_path):
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    wm = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    orch._MISSIONS["t_nn2"] = wm
    out = orch.node_integrate({"planned": [], "execution_reports": [], "cycle": 0,
                               "netns_missing": True}, {"configurable": {"thread_id": "t_nn2"}})
    assert out["netns_missing"] is False


def _smb_exhausted(thread_id, monkeypatch):
    import orchestrator as orch
    # Builtin catalog ONLY: these tests are about exhausting the service's builtin
    # techniques, not the local operator arsenal (catalog/operator/*.yaml),
    # which would make the result machine-dependent.
    monkeypatch.setattr(orch, "_CATALOG", load_catalog(operator_dir="catalog/__none__"))
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    for tid in ("smb.port_probe", "smb.enum_shares"):
        wm.mark_technique("127.0.0.1", "smb", tid, inputs_fp="", port=445)
    orch._MISSIONS[thread_id] = wm
    return wm


def test_route_continues_to_let_the_author_handle_an_exhausted_service(monkeypatch):
    # All the service's builtin techniques tried: the mission must go back through
    # decide, where the LLM author takes over — not stop before.
    import orchestrator as orch
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    _smb_exhausted("t_route_dry", monkeypatch)
    base = {"cycle": 1, "max_cycles": 6, "thread_id": "t_route_dry"}
    assert route_after_integrate(base) == "continue"
    # without a network perimeter, an LLM technique could not run: finish
    assert route_after_integrate({**base, "netns_missing": True}) == "finish"


def test_author_retries_a_dry_service_up_to_the_cap(monkeypatch):
    # The author proposes nothing usable each time; the attempt counts anyway.
    # With the cap at 2, a dry service is re-authored twice then stops — and the
    # loop finishes once the service is no longer authorable.
    import orchestrator as orch
    import offense.catalog_author as author
    monkeypatch.setenv("PIRATECREW_AUTHOR_TRIES", "2")
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    monkeypatch.setattr(orch, "_rag_for_author", lambda svc, search=None: "")
    calls = []
    monkeypatch.setattr(author, "author_technique",
                        lambda svc, ctx, invoke, **kw: calls.append(svc) or None)
    _smb_exhausted("t_author_cap", monkeypatch)
    cfg = {"configurable": {"thread_id": "t_author_cap"}}
    for _ in range(3):                      # 3 decide cycles, cap = 2
        orch.node_decide({"discovered_services": []}, cfg)
    assert calls == ["smb", "smb"]          # re-authored twice, then capped
    assert route_after_integrate({"cycle": 2, "max_cycles": 10,
                                  "thread_id": "t_author_cap"}) == "finish"


def test_route_does_not_loop_on_an_llm_technique_in_propose_only(monkeypatch):
    import orchestrator as orch
    from catalog.loader import Technique
    tech = Technique(id="llm.x", name="x", domain="ad", service="smb", requires=set(),
                     tool="smbclient", command_template="smbclient -L //{target} -N",
                     success_signal="Sharename", provided_by="llm")
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    wm.add_evidence({"kind": "llm_technique", "service": "smb", "id": "llm.x"})
    orch._MISSIONS["t_route_po"] = wm
    base = {"cycle": 1, "max_cycles": 6, "thread_id": "t_route_po"}
    assert route_after_integrate(base) == "continue"
    monkeypatch.setattr(orch, "_PROPOSE_ONLY", True)
    assert route_after_integrate(base) == "finish"      # proposed, never executed: no loop


def test_route_finishes_when_only_netns_blocked_tasks_remain(monkeypatch):
    # Without the network perimeter, operator/llm techniques are not runnable:
    # the loop does not spin idle up to the cycle cap.
    import orchestrator as orch
    from catalog.loader import Technique
    tech = Technique(id="op.n", name="n", domain="network", service="smb", requires=set(),
                     tool="nmap", command_template="nmap -sV {target}",
                     success_signal="open", provided_by="operator")
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS["t_route_netns"] = wm
    base = {"cycle": 1, "max_cycles": 6, "thread_id": "t_route_netns"}
    assert route_after_integrate(base) == "continue"
    assert route_after_integrate({**base, "netns_missing": True}) == "finish"


def test_netns_missing_is_a_declared_state_channel():
    # LangGraph only accepts, as node output, keys declared in the state.
    import orchestrator as orch
    assert "netns_missing" in orch.MissionState.__annotations__


def test_default_max_cycles_from_env(monkeypatch):
    # The cycle cap default is configurable via PIRATECREW_MAX_CYCLES (default 10);
    # an absent/invalid/<1 value falls back to the default, never raises.
    import orchestrator as orch
    monkeypatch.delenv("PIRATECREW_MAX_CYCLES", raising=False)
    assert orch._default_max_cycles() == 10
    monkeypatch.setenv("PIRATECREW_MAX_CYCLES", "15")
    assert orch._default_max_cycles() == 15
    monkeypatch.setenv("PIRATECREW_MAX_CYCLES", "abc")   # invalide -> défaut
    assert orch._default_max_cycles() == 10
    monkeypatch.setenv("PIRATECREW_MAX_CYCLES", "0")     # < 1 -> défaut
    assert orch._default_max_cycles() == 10


def test_blocked_tool_set_aside_only_when_uninstallable_or_declined(monkeypatch, tmp_path):
    # A technique blocked on a missing tool is set aside (marked) ONLY when the tool
    # cannot be auto-installed (invalid package name) or was refused/failed. A valid,
    # not-yet-declined tool stays replannable (gate / install-then-relaunch).
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    _patch_fake_agent(monkeypatch)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 22, name="ssh")
    wm.add_evidence({"kind": "tool_install_declined", "tool": "ncat"})   # (c) declined/failed
    orch._MISSIONS["t_setaside"] = wm
    cfg = {"configurable": {"thread_id": "t_setaside"}}
    base = {"host": "127.0.0.1", "service": "ssh", "port": 22, "inputs_fp": ""}
    reports = [
        {"status": "blocked_missing_tool", "tool": "x (prose / y)", "technique": "t-prose", **base},
        {"status": "blocked_missing_tool", "tool": "nmap", "technique": "t-valid", **base},
        {"status": "blocked_missing_tool", "tool": "ncat", "technique": "t-declined", **base},
    ]
    orch.node_integrate({"execution_reports": reports, "cycle": 0}, cfg)
    assert wm.is_tried("127.0.0.1", "ssh", "t-prose", "", 22) is True      # invalid pkg name -> set aside
    assert wm.is_tried("127.0.0.1", "ssh", "t-valid", "", 22) is False     # valid + not declined -> replannable
    assert wm.is_tried("127.0.0.1", "ssh", "t-declined", "", 22) is True   # declined/failed -> set aside


def test_set_aside_tool_is_dropped_from_planning(monkeypatch, tmp_path):
    # End-to-end: a set-aside technique disappears from plan_tasks the next cycle
    # (breaks the livelock). inputs_fp/port are taken from plan_tasks so the ledger
    # key matches exactly what node_execute would have produced.
    import orchestrator as orch
    from state import mission_io
    from catalog.loader import Technique
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    _patch_fake_agent(monkeypatch)
    tech = Technique(id="t-prose", name="n", domain="ssh", service="ssh", requires=set(),
                     tool="x (prose / y)", command_template="nmap -p {port} {target}",
                     success_signal="ok", provided_by="llm", opens_session=False)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 22, name="ssh")
    orch._MISSIONS["t_drop"] = wm
    cfg = {"configurable": {"thread_id": "t_drop"}}
    planned = orch.plan_tasks(wm, [tech])
    t = next(t for t in planned if t["technique_id"] == "t-prose")   # planned before set-aside
    reports = [{"status": "blocked_missing_tool", "tool": "x (prose / y)", "technique": "t-prose",
                "host": t["host"], "service": t["service"], "port": t["port"],
                "inputs_fp": t["inputs_fp"]}]
    orch.node_integrate({"execution_reports": reports, "cycle": 0}, cfg)
    assert all(x["technique_id"] != "t-prose" for x in orch.plan_tasks(wm, [tech]))   # dropped after


def test_missing_tool_hint_lists_only_installable_undeclined(monkeypatch, tmp_path):
    # The "waiting for a missing tool" hint tells the operator to `apt install` + relaunch.
    # It must list ONLY tools a relaunch would actually unblock: installable (valid package
    # name) AND not already declined/failed. A set-aside tool (invalid package name, or
    # declined) in that apt hint is a false instruction that spins the operator in circles.
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    _patch_fake_agent(monkeypatch)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 22, name="ssh")
    wm.add_evidence({"kind": "tool_install_declined", "tool": "ncat"})
    orch._MISSIONS["t_hint"] = wm
    cfg = {"configurable": {"thread_id": "t_hint"}}
    base = {"host": "127.0.0.1", "service": "ssh", "port": 22, "inputs_fp": ""}
    reports = [
        {"status": "blocked_missing_tool", "tool": "x (prose / y)", "technique": "t-prose", **base},
        {"status": "blocked_missing_tool", "tool": "nmap", "technique": "t-valid", **base},
        {"status": "blocked_missing_tool", "tool": "ncat", "technique": "t-declined", **base},
    ]
    final = orch.node_integrate({"execution_reports": reports, "cycle": 0}, cfg)["final_response"]
    assert "sudo apt install -y nmap" in final     # installable + not declined -> actionable
    assert "apt install -y ncat" not in final       # declined/failed -> not re-offered
    assert "x (prose / y)" not in final              # invalid package name -> never offered


# --- Livelock #2: decide and route must agree on "is there progress to make?" --- #
# A technique that is planned but cannot run (missing tool, or a proposal awaiting the
# operator) used to keep the plan non-empty, so decide never authored — while the route
# kept answering "continue" for the author. See
# docs/superpowers/specs/2026-11-24-livelock-outil-valide-manquant-diagnostic.md.

def _absent_tool_technique():
    from catalog.loader import Technique
    # `ssh-user-enum`: a syntactically valid package name that is not installed.
    return Technique(id="ssh.absent-tool", name="n", domain="recon", service="ssh",
                     requires=set(), tool="ssh-user-enum",
                     command_template="ssh-user-enum -p {port} {target}",
                     success_signal="ok", provided_by="llm", opens_session=False)


def _world_blocked_ssh_and_dry_service(thread_id):
    """ssh has one (planned) technique; `jetdirect` has none: a dry, authorable service."""
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 22, name="ssh")
    wm.add_service("127.0.0.1", 9100, name="jetdirect")
    orch._MISSIONS[thread_id] = wm
    return wm


@pytest.mark.parametrize("case, tool_present, authorized, propose_only, netns_missing, want_authored", [
    ("planned technique blocked on a missing tool", False, False, False, False, ["jetdirect"]),
    ("planned llm technique only proposed (propose-only)", True, False, True, False, ["jetdirect"]),
    ("tool present AND authorised: a runnable task remains, the author waits",
     True, True, False, False, []),
    ("tool present but NOT authorised (A3): not runnable, so the author's turn",
     True, False, False, False, ["jetdirect"]),
    ("no network perimeter: nothing the author writes could run", False, False, False, True, []),
])
def test_decide_authors_when_no_planned_task_can_run(monkeypatch, case, tool_present, authorized,
                                                    propose_only, netns_missing, want_authored):
    import orchestrator as orch
    import offense.catalog_author as author
    monkeypatch.setattr(orch, "_CATALOG", [_absent_tool_technique()])
    monkeypatch.setattr(orch.shutil, "which",
                        lambda b: "/usr/bin/" + b if tool_present else None)
    monkeypatch.setattr(orch, "_PROPOSE_ONLY", propose_only)
    monkeypatch.setattr(orch, "_rag_for_author", lambda svc, search=None: "")
    calls = []
    monkeypatch.setattr(author, "author_technique",
                        lambda svc, ctx, invoke, **kw: calls.append(svc) or None)
    tid = f"t_decide_norun_{tool_present}_{authorized}_{propose_only}_{netns_missing}"
    wm = _world_blocked_ssh_and_dry_service(tid)
    if authorized:   # operator authorised ssh-user-enum this mission (A3) -> the task is runnable
        wm.add_evidence({"kind": "tool_allowed", "tool": "ssh-user-enum", "via": "prompt"})
    out = orch.node_decide({"discovered_services": [], "netns_missing": netns_missing},
                           {"configurable": {"thread_id": tid}})
    assert calls == want_authored, case
    # the technique that cannot run stays planned (reported / replannable), authoring or not
    assert [t["technique_id"] for t in out["planned"]] == ["ssh.absent-tool"], case


def test_route_asks_to_install_before_handing_over_to_the_author(monkeypatch):
    # Nothing runnable, an installable tool is pending AND a service is still authorable:
    # the operator is asked first (the answer unblocks or sets aside the technique).
    import orchestrator as orch
    monkeypatch.setattr(orch, "_CATALOG", [_absent_tool_technique()])
    monkeypatch.setattr(orch.shutil, "which", lambda b: None)
    _world_blocked_ssh_and_dry_service("t_route_gate_first")
    base = {"cycle": 5, "max_cycles": 10, "thread_id": "t_route_gate_first",
            "pending_installs": ["ssh-user-enum"]}
    authz = {**base, "pending_installs": [], "pending_authorizations": ["hydra"]}
    monkeypatch.setattr(orch, "_INSTALL_GATE", True)
    assert route_after_integrate(dict(base)) == "install_gate"
    assert route_after_integrate(dict(authz)) == "install_gate"   # A3: a pending authorisation also gates
    assert route_after_integrate({**base, "pending_installs": []}) == "continue"   # author's turn
    monkeypatch.setattr(orch, "_INSTALL_GATE", False)
    assert route_after_integrate(dict(base)) == "continue"      # non-interactive: author's turn
    assert route_after_integrate(dict(authz)) == "continue"     # non-interactive: never loops to the gate


def _run_authored_absent_tool_mission(monkeypatch, tmp_path, tid, gate):
    """The 2026-11-24 run in miniature, on the REAL decide/execute/integrate/route/gate:
    the author writes one ssh technique whose tool is a valid package name that is not
    installed, and never manages to write anything for the other dry service."""
    import orchestrator as orch
    import offense.catalog_author as author
    from state import mission_io
    from langgraph.graph import StateGraph, START, END
    from langgraph.checkpoint.memory import MemorySaver
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    monkeypatch.setattr(orch, "_CATALOG", [])
    monkeypatch.setattr(orch.shutil, "which", lambda b: None)
    monkeypatch.setattr(orch, "_INSTALL_GATE", gate)
    monkeypatch.setattr(orch, "_rag_for_author", lambda svc, search=None: "")
    monkeypatch.setenv("PIRATECREW_AUTHOR_TRIES", "2")
    authored = []

    def fake_author(svc, ctx, invoke, **kw):
        authored.append(svc)
        return _absent_tool_technique() if authored == ["ssh"] else None
    monkeypatch.setattr(author, "author_technique", fake_author)
    wm = _world_blocked_ssh_and_dry_service(tid)

    g = StateGraph(orch.MissionState)
    g.add_node("decide", orch.node_decide)
    g.add_node("execute", orch.node_execute)
    g.add_node("integrate", orch.node_integrate)
    g.add_node("install_gate", orch.install_gate)
    g.add_edge(START, "decide")
    g.add_edge("decide", "execute")
    g.add_edge("execute", "integrate")
    g.add_conditional_edges("integrate", orch.route_after_integrate,
                            {"continue": "decide", "finish": END, "install_gate": "install_gate"})
    g.add_edge("install_gate", "decide")
    app = g.compile(checkpointer=MemorySaver())

    prompts = []
    out = orch.drive_mission(
        app.invoke, {"configurable": {"thread_id": tid}, "recursion_limit": 100},
        {"cycle": 0, "thread_id": tid, "max_cycles": 10, "planned": [], "execution_reports": []},
        prompt=lambda text: prompts.append(text) or "n",          # the operator declines
        install=lambda pkg: {"status": "failed"})
    return wm, out, prompts, authored


def test_authored_absent_tool_no_longer_spins_to_the_cap_interactive(monkeypatch, tmp_path):
    wm, out, prompts, authored = _run_authored_absent_tool_mission(
        monkeypatch, tmp_path, "t_e2e_absent_gate_on", gate=True)
    assert len(prompts) == 1 and "ssh-user-enum" in prompts[0]   # asked once, never re-asked
    assert wm.is_tried("127.0.0.1", "ssh", "ssh.absent-tool", "", 22) is True   # declined -> set aside
    assert authored.count("jetdirect") == 2                      # the author was not starved (cap = 2)
    assert out["cycle"] < 10                                     # ended by exhaustion, not the cycle cap


def test_authored_absent_tool_no_longer_spins_to_the_cap_non_interactive(monkeypatch, tmp_path):
    wm, out, prompts, authored = _run_authored_absent_tool_mission(
        monkeypatch, tmp_path, "t_e2e_absent_gate_off", gate=False)
    assert prompts == []                                         # gate OFF: nobody is asked
    assert authored.count("jetdirect") == 2                      # the author was not starved (cap = 2)
    assert out["cycle"] < 10                                     # ended by exhaustion, not the cycle cap
    # Option Y kept: not declined -> not set aside, still "install it then relaunch"
    assert wm.is_tried("127.0.0.1", "ssh", "ssh.absent-tool", "", 22) is False
    assert "sudo apt install -y ssh-user-enum" in out["final_response"]


# --- A3: authorising a present-but-unallowlisted tool ---------------------------- #

def test_blocked_tool_not_allowed_set_aside_rules(monkeypatch, tmp_path):
    # node_integrate on blocked_tool_not_allowed: an unauthorisable binary (deny=True) OR one the
    # operator already refused this mission (tool_allow_declined) is set aside (is_tried, so the
    # loop stops spinning it); a plain unknown binary stays replannable until the gate asks.
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    _patch_fake_agent(monkeypatch)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 22, name="ssh")
    wm.add_evidence({"kind": "tool_allow_declined", "tool": "hydra"})   # already refused this run
    orch._MISSIONS["t_tna"] = wm
    cfg = {"configurable": {"thread_id": "t_tna"}}
    base = {"host": "127.0.0.1", "service": "ssh", "port": 22, "inputs_fp": ""}
    reports = [
        {"status": "blocked_tool_not_allowed", "tool": "bash", "deny": True, "technique": "t-deny", **base},
        {"status": "blocked_tool_not_allowed", "tool": "hydra", "deny": False, "technique": "t-decl", **base},
        {"status": "blocked_tool_not_allowed", "tool": "ncrack", "deny": False, "technique": "t-open", **base},
    ]
    orch.node_integrate({"execution_reports": reports, "cycle": 0}, cfg)
    assert wm.is_tried("127.0.0.1", "ssh", "t-deny", "", 22) is True    # unauthorisable -> set aside
    assert wm.is_tried("127.0.0.1", "ssh", "t-decl", "", 22) is True    # already refused -> set aside
    assert wm.is_tried("127.0.0.1", "ssh", "t-open", "", 22) is False   # unknown, not refused -> replannable


def test_denylisted_tool_in_evidence_is_still_refused():
    # Review Focus 2: even if a deny-listed binary carried a gate 'via' marker in a tool_allowed
    # evidence, the deny list still wins at binary_allowed — the allow set can never re-enable a
    # shell/interpreter.
    import orchestrator as orch
    from offense.guardrails import binary_allowed
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_evidence({"kind": "tool_allowed", "tool": "bash", "via": "prompt"})
    allow = orch._trusted_allow_set([], world=wm)
    assert "bash" in allow                                     # present in the allow set...
    ok, msg = binary_allowed("bash -c id", allow)
    assert ok is False and "not allowed" in msg                # ...but refused anyway (deny wins)


class _RunsHydra:
    """Fake agent that actually invokes run_offensive_command once with a hydra template."""
    def __init__(self, tool):
        self.tool = tool

    def invoke(self, payload, config=None):
        self.tool.invoke({"command": "hydra -l x {target} ssh"})
        return {"messages": [type("M", (), {"type": "ai", "content": "done"})()]}


def test_authorized_tool_executes_through_real_allow_set(monkeypatch, tmp_path):
    # Once hydra is authorised (tool_allowed via the gate), the allow set handed to the REAL
    # run_offensive_command must include it, so the agent's hydra command actually runs — not a
    # mocked allow set (this is what catches the "world not passed at node_execute" bug).
    import orchestrator as orch
    from state import mission_io
    from catalog.loader import Technique
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    monkeypatch.setattr("offense.executor.execute_command", lambda rendered, **kw: ("done", "logged in"))
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent",
                        lambda domain, world=None, mission_context="", *, extra_tools=None, model=None:
                        _RunsHydra(extra_tools[0]))
    tech = Technique(id="llm.hydra", name="h", domain="network", service="ssh", requires=set(),
                     tool="hydra", command_template="hydra -l x {target} ssh",
                     success_signal="logged in", provided_by="llm")
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 22, name="ssh")
    wm.add_evidence({"kind": "tool_allowed", "tool": "hydra", "via": "prompt"})   # operator authorised
    orch._MISSIONS["t_auth_run"] = wm
    state = {"planned": [{"technique_id": "llm.hydra", "host": "127.0.0.1", "service": "ssh",
                          "port": 22, "inputs_fp": ""}], "rag_context": ""}
    reports = orch.node_execute(state, {"configurable": {"thread_id": "t_auth_run"}})["execution_reports"]
    assert reports[0]["status"] == "done"      # authorised -> pre-check ok -> hydra ran


def _run_present_unallowed_tool_mission(monkeypatch, tmp_path, tid, answer, gate=True):
    """Real decide/execute/integrate/route/gate: ONE llm technique whose tool (hydra) is PRESENT
    but not allowlisted. The operator answers `answer` at the [OUTIL] gate. The allow set and
    binary_allowed are the REAL ones (not mocked). `gate=False` = non-interactive (no gate)."""
    import orchestrator as orch
    import offense.catalog_author as author
    from state import mission_io
    from catalog.loader import Technique
    from langgraph.graph import StateGraph, START, END
    from langgraph.checkpoint.memory import MemorySaver
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    monkeypatch.setattr(orch.shutil, "which", lambda b: "/usr/bin/" + b)   # hydra present on PATH
    monkeypatch.setattr(orch, "_INSTALL_GATE", gate)
    monkeypatch.setattr(orch, "_rag_for_author", lambda svc, search=None: "")
    monkeypatch.setenv("PIRATECREW_AUTHOR_TRIES", "1")
    monkeypatch.setattr(author, "author_technique", lambda svc, ctx, invoke, **kw: None)
    ran = []
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda rendered, **kw: ran.append(rendered) or ("done", "logged in"))
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent",
                        lambda domain, world=None, mission_context="", *, extra_tools=None, model=None:
                        _RunsHydra(extra_tools[0]))
    tech = Technique(id="llm.hydra", name="h", domain="network", service="ssh", requires=set(),
                     tool="hydra", command_template="hydra -l x {target} ssh",
                     success_signal="logged in", provided_by="llm", opens_session=False)
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 22, name="ssh")
    orch._MISSIONS[tid] = wm
    g = StateGraph(orch.MissionState)
    g.add_node("decide", orch.node_decide)
    g.add_node("execute", orch.node_execute)
    g.add_node("integrate", orch.node_integrate)
    g.add_node("install_gate", orch.install_gate)
    g.add_edge(START, "decide")
    g.add_edge("decide", "execute")
    g.add_edge("execute", "integrate")
    g.add_conditional_edges("integrate", orch.route_after_integrate,
                            {"continue": "decide", "finish": END, "install_gate": "install_gate"})
    g.add_edge("install_gate", "decide")
    app = g.compile(checkpointer=MemorySaver())
    prompts = []
    out = orch.drive_mission(
        app.invoke, {"configurable": {"thread_id": tid}, "recursion_limit": 100},
        {"cycle": 0, "thread_id": tid, "max_cycles": 10, "planned": [], "execution_reports": []},
        prompt=lambda text: prompts.append(text) or answer)
    return wm, out, prompts, ran


def test_authorize_present_tool_oui_runs_then_terminates(monkeypatch, tmp_path):
    # "oui": the gate authorises hydra, the next cycle actually runs it, the mission terminates.
    wm, out, prompts, ran = _run_present_unallowed_tool_mission(
        monkeypatch, tmp_path, "t_authz_oui", answer="o")
    assert any("[OUTIL]" in p and "hydra" in p for p in prompts)         # asked to authorise
    assert any("hydra" in r for r in ran)                                # authorised -> hydra RAN
    assert wm.is_tried("127.0.0.1", "ssh", "llm.hydra", "", 22) is True
    assert out["cycle"] < 10                                             # terminated, no livelock


def test_authorize_present_tool_non_sets_aside_not_reproposed(monkeypatch, tmp_path):
    # "non": hydra is set aside, never runs, and is asked about exactly once.
    wm, out, prompts, ran = _run_present_unallowed_tool_mission(
        monkeypatch, tmp_path, "t_authz_non", answer="n")
    assert len([p for p in prompts if "[OUTIL]" in p]) == 1              # asked once, never re-asked
    assert not any("hydra" in r for r in ran)                           # refused -> hydra never ran
    assert wm.is_tried("127.0.0.1", "ssh", "llm.hydra", "", 22) is True  # set aside
    assert out["cycle"] < 10


def test_non_interactive_unallowed_tool_no_livelock(monkeypatch, tmp_path):
    # RF3 / review I2: non-interactive run (no gate), one llm technique whose tool is PRESENT but
    # NOT allowlisted. It must NOT prompt and must NOT spin to the cycle cap: the A3 pre-check keeps
    # it out of _runnable_tasks, the author is asked for an alternative and (here) returns None, so
    # the mission terminates by exhaustion.
    wm, out, prompts, ran = _run_present_unallowed_tool_mission(
        monkeypatch, tmp_path, "t_authz_noninteractive", answer="o", gate=False)
    assert prompts == []                        # non-interactive: never prompted
    assert not any("hydra" in r for r in ran)   # unallowlisted tool never ran
    assert out["cycle"] < 10                     # terminated by exhaustion, no livelock


def test_non_interactive_unallowed_tool_is_named_in_summary(monkeypatch, tmp_path):
    # C5 / §4.4: non-interactive run, one llm technique whose present binary is NOT allowlisted. The
    # final summary must NAME the binary and say how to authorise it (relaunch interactively, or add
    # it to the allowlist file) — otherwise the mission ends "Exhausted" telling the operator nothing.
    wm, out, prompts, ran = _run_present_unallowed_tool_mission(
        monkeypatch, tmp_path, "t_authz_named", answer="o", gate=False)
    assert "hydra" in out["final_response"]                       # the blocked binary is named
    assert "allowed-tools.txt" in out["final_response"]           # and how to authorise it
    assert out["cycle"] < 10                                      # no loop to the cycle cap


def test_author_context_lists_allowed_bins_and_forbids_interpreters():
    # A4: the author is told, factually, which binaries are executable (the allowlist) and that
    # shells/interpreters/wrappers never are — so it stops proposing techniques that can't run.
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    wm.add_service("10.0.0.1", 445, name="smb")
    ctx = orch._author_context(wm, "smb", allow={"nmap", "smbclient"})
    assert "nmap" in ctx and "smbclient" in ctx
    assert "interpreter" in ctx.lower() or "shell" in ctx.lower()


def test_announced_binaries_drops_python_wrappers():
    # C6: builtin techniques declare Python-wrapper tools (http_get, tcp_port_check, ...) that land
    # in the trusted allow set but are NOT executable binaries. The announced list keeps the real
    # binaries and drops the wrappers (announcing one makes the agent 127 on it, reported 'done').
    import orchestrator as orch
    out = orch._announced_binaries({"smbclient", "nmap", "ffuf", "http_get", "tcp_port_check"})
    assert "smbclient" in out and "nmap" in out and "ffuf" in out
    assert "http_get" not in out and "tcp_port_check" not in out


def test_author_context_omits_python_wrapper_tool_names():
    # C6: the author must not be told a Python wrapper is executable.
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    wm.add_service("10.0.0.1", 445, name="smb")
    ctx = orch._author_context(wm, "smb", allow={"smbclient", "http_get", "tcp_port_check"})
    assert "smbclient" in ctx
    assert "http_get" not in ctx and "tcp_port_check" not in ctx


def test_author_context_includes_operator_declined():
    # A4: tools the operator refused to authorise this mission are named so the author won't
    # re-propose them.
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    wm.add_service("10.0.0.1", 445, name="smb")
    wm.add_evidence({"kind": "tool_allow_declined", "tool": "hydra"})
    ctx = orch._author_context(wm, "smb", allow={"nmap"})
    assert "hydra" in ctx and "refused" in ctx.lower()


def test_audit_traces_gate_prompt_and_decision(monkeypatch, tmp_path):
    # A5: the gate prompt (drive_mission) and each recorded decision (gate node) leave STRUCTURAL
    # audit lines — package/binary names and outcomes only, never argv or a secret.
    import orchestrator as orch
    from state import mission_io
    from langgraph.graph import StateGraph, START, END
    from langgraph.checkpoint.memory import MemorySaver
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    tid = "t_audit_gate"
    orch._MISSIONS[tid] = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))

    def seed(state, config):
        return {"pending_installs": ["ncat", "nikto"], "pending_authorizations": ["hydra"]}
    g = StateGraph(orch.MissionState)
    g.add_node("seed", seed)
    g.add_node("install_gate", orch.install_gate)
    g.add_edge(START, "seed")
    g.add_edge("seed", "install_gate")
    g.add_edge("install_gate", END)
    app = g.compile(checkpointer=MemorySaver())
    answers = iter(["o", "n", "o"])    # ncat installed ; nikto declined ; hydra authorised
    orch.drive_mission(
        app.invoke, {"configurable": {"thread_id": tid}, "recursion_limit": 50},
        {"cycle": 0, "thread_id": tid, "planned": [], "execution_reports": []},
        prompt=lambda *_: next(answers),
        install=lambda p: {"status": "installed" if p == "ncat" else "failed"})
    log = (tmp_path / "audit.log").read_text(encoding="utf-8", errors="replace")
    assert "TOOL_GATE | prompt ncat" in log and "TOOL_GATE | prompt hydra" in log
    assert "INSTALL | ncat -> installed" in log
    assert "INSTALL | nikto -> declined" in log
    assert "TOOL_ALLOW | ncat -> allowed (install)" in log    # installed => authorised
    assert "TOOL_ALLOW | hydra -> allowed (prompt)" in log     # operator authorised the present tool


def test_gate_eof_is_decline_not_crash(monkeypatch, tmp_path):
    # Spec §4.4 / review M3: Ctrl-D (EOFError) at the gate is a REFUSAL, not a mission crash.
    import orchestrator as orch
    from state import mission_io
    from langgraph.graph import StateGraph, START, END
    from langgraph.checkpoint.memory import MemorySaver
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    tid = "t_gate_eof"
    orch._MISSIONS[tid] = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    writes = []

    def seed(state, config):
        return {"pending_installs": ["ncat"], "pending_authorizations": ["hydra"]}
    g = StateGraph(orch.MissionState)
    g.add_node("seed", seed)
    g.add_node("install_gate", orch.install_gate)
    g.add_edge(START, "seed")
    g.add_edge("seed", "install_gate")
    g.add_edge("install_gate", END)
    app = g.compile(checkpointer=MemorySaver())

    def eof_prompt(*_):
        raise EOFError()
    out = orch.drive_mission(
        app.invoke, {"configurable": {"thread_id": tid}, "recursion_limit": 50},
        {"cycle": 0, "thread_id": tid, "planned": [], "execution_reports": []},
        prompt=eof_prompt,
        install=lambda p: writes.append(("install", p)) or {"status": "installed"},
        allow_writer=lambda b: writes.append(("allow", b)))
    assert out is not None            # no crash: EOF handled, mission completed
    assert writes == []               # EOF = decline for BOTH gates: nothing installed or allowed


def test_execute_excerpt_prefers_rendered_evidence():
    # N2: the author's excerpt is the REAL last command's output (the evidence that carries a
    # `rendered` command), not the agent's final summary evidence (which carries no `rendered`).
    import orchestrator as orch
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_evidence({"phase": "execute", "technique": "t1", "host": "127.0.0.1",
                     "raw": "REAL nmap output: 445/tcp open", "rendered": "nmap -p445 127.0.0.1"})
    wm.add_evidence({"phase": "execute", "technique": "t1", "host": "127.0.0.1",
                     "raw": "Agent summary: I scanned the host."})   # later, but no rendered
    ex = orch._execute_excerpt(wm, "t1", "127.0.0.1")
    assert "REAL nmap output" in ex and "Agent summary" not in ex
