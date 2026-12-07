"""A mission asked on the whole scope (no IP in the request) covers the scope's
hosts — never an implicit 127.0.0.1 target."""

import pytest

from scope import Scope, ScopeError, set_active_scope
from state.world_model import WorldModel


def _capture_agent(monkeypatch, raw="OK (fake)"):
    """Fake recon agent that records what it was asked."""
    calls = []

    class _Msg:
        content = raw

    class _FakeAgent:
        def invoke(self, payload, config=None):
            calls.append({"query": payload["messages"][0][1]})
            return {"messages": [_Msg()]}

    def _build(domain, world=None, mission_context="", **_kw):
        calls.append({"ctx": mission_context})
        return _FakeAgent()

    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    return calls


def _answering(monkeypatch, alive, icmp=(), udp=(), icmp_ok=True):
    """Host-discovery stub: only the hosts in `alive` answer on TCP, `icmp` to ping,
    `udp` to the UDP requests; nmap finds nothing. Returns the set of hosts probed
    in TCP."""
    import orchestrator as orch
    swept = set()

    def _answers(h, p, timeout=1.0):
        swept.add(h)
        return h in alive

    monkeypatch.setattr(orch, "_host_answers", _answers)
    monkeypatch.setattr(orch, "_icmp_answers", lambda h, timeout=1.0: h in icmp)
    monkeypatch.setattr(orch, "_udp_answers", lambda h, p, d, timeout=1.0: h in udp)
    monkeypatch.setattr(orch, "_icmp_available", lambda: icmp_ok)
    monkeypatch.setattr(orch, "nmap_discover", lambda hosts, tcp_ports, **kw: (set(), None))
    return swept


def _nmap_pass(monkeypatch, up=(), skip=None):
    """nmap pass stub (call after _answering). Returns the host lists it received."""
    import orchestrator as orch
    received = []

    def _discover(hosts, tcp_ports, **kw):
        received.append(list(hosts))
        return set(up) & set(hosts), skip

    monkeypatch.setattr(orch, "nmap_discover", _discover)
    return received


def _must_not_ping(h, timeout=1.0):
    raise AssertionError("ICMP must not run")


def _run_recon(w, tid, target="", question=""):
    import orchestrator as orch
    orch._MISSIONS[tid] = w
    return orch.node_recon({"target": target, "cycle": 0, "question": question, "max_cycles": 6},
                           {"configurable": {"thread_id": tid}})


def _recording_probe(monkeypatch, open_ports):
    """Port-scan stub: records every (host, port) probed."""
    import orchestrator as orch
    probed = []

    def _probe(h, p, timeout=1.0):
        probed.append((h, p))
        return (h, p) in open_ports

    monkeypatch.setattr(orch, "_port_open", _probe)
    monkeypatch.setattr(orch, "_http_name", lambda h, p: None)
    return probed


def test_request_without_ip_targets_the_whole_scope():
    import orchestrator as orch
    assert orch.target_from_request("run an audit on the whole scope") == ""
    assert orch.target_from_request("lance-toi sur tout le périmètre") == ""
    assert orch.target_from_request("audit 10.10.10.5 then 10.10.10.6") == "10.10.10.5"


def test_whole_scope_recon_never_targets_loopback(monkeypatch):
    import orchestrator as orch
    import scope as scope_mod
    from pathlib import Path
    # The agent's raw text names an open SMB port: without a single target, it must
    # not be pinned on a made-up host (formerly 127.0.0.1).
    calls = _capture_agent(monkeypatch, raw="445/tcp open microsoft-ds")
    _answering(monkeypatch, {"10.10.10.1", "10.10.10.2"})
    _recording_probe(monkeypatch, {("10.10.10.1", 80), ("10.10.10.2", 445)})
    w = WorldModel(scope=Scope.from_lines(["10.10.10.1/32", "10.10.10.2/32"]))
    orch._MISSIONS["t_whole_scope"] = w
    orch.node_recon({"target": "", "cycle": 0, "question": "audit the whole scope", "max_cycles": 6},
                    {"configurable": {"thread_id": "t_whole_scope"}})
    asked = " ".join(c.get("ctx", "") + c.get("query", "") for c in calls)
    assert "127.0.0.1" not in asked
    assert "10.10.10.1" in asked and "10.10.10.2" in asked      # the agent works on the scope's live hosts
    assert "127.0.0.1" not in w.hosts                            # nothing pinned on the loopback
    assert set(w.hosts) == {"10.10.10.1", "10.10.10.2"}
    assert [s.port for s in w.hosts["10.10.10.1"].services] == [80]   # SMB not mis-attributed
    audit = Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8")
    assert "RECON | whole scope" in audit and "127.0.0.1" not in audit


def test_whole_scope_recon_without_live_host_skips_the_agent(monkeypatch):
    import orchestrator as orch
    calls = _capture_agent(monkeypatch)
    _answering(monkeypatch, set())
    probed = _recording_probe(monkeypatch, set())
    w = WorldModel(scope=Scope.from_lines(["10.10.10.1/32"]))
    orch._MISSIONS["t_whole_scope_empty"] = w
    out = orch.node_recon({"target": "", "cycle": 0, "question": "", "max_cycles": 6},
                          {"configurable": {"thread_id": "t_whole_scope_empty"}})
    assert probed == []                     # silent address: no port scan, no full-range escalation
    assert calls == []                      # no host to hand over: no LLM call
    assert out["discovered_services"] == []
    assert "127.0.0.1" not in w.hosts


def test_sweep_keeps_the_port_scan_off_silent_addresses(monkeypatch):
    import orchestrator as orch
    _capture_agent(monkeypatch)
    # .1 answers with an open common port; .3 answers (closed ports) but has no common
    # service → full-range escalation; .2 never answers → never port-scanned.
    swept = _answering(monkeypatch, {"10.10.10.1", "10.10.10.3"})
    probed = _recording_probe(monkeypatch, {("10.10.10.1", 22)})
    w = WorldModel(scope=Scope.from_lines(["10.10.10.1/32", "10.10.10.2/32", "10.10.10.3/32"]))
    orch._MISSIONS["t_sweep"] = w
    orch.node_recon({"target": "", "cycle": 0, "question": "", "max_cycles": 6},
                    {"configurable": {"thread_id": "t_sweep"}})
    assert swept == {"10.10.10.1", "10.10.10.2", "10.10.10.3"}   # the sweep covers the whole scope
    per_host = {h: sum(1 for ph, _ in probed if ph == h) for h in swept}
    assert per_host["10.10.10.2"] == 0
    assert per_host["10.10.10.1"] == len(orch.DEFAULT_RECON_PORTS)
    assert per_host["10.10.10.3"] == len(orch.DEFAULT_RECON_PORTS) + 65535
    assert orch._port_scanned_hosts(w) == {"10.10.10.1", "10.10.10.3"}


def test_named_target_is_port_scanned_even_if_silent_to_the_sweep(monkeypatch):
    import orchestrator as orch
    _capture_agent(monkeypatch)
    _answering(monkeypatch, set())
    probed = _recording_probe(monkeypatch, {("10.10.10.2", 80)})
    w = WorldModel(scope=Scope.from_lines(["10.10.10.1/32", "10.10.10.2/32"]))
    orch._MISSIONS["t_named_silent"] = w
    orch.node_recon({"target": "10.10.10.2", "cycle": 0, "question": "", "max_cycles": 6},
                    {"configurable": {"thread_id": "t_named_silent"}})
    assert {h for h, _ in probed} == {"10.10.10.2"}       # the operator named it: scanned
    assert [s.port for s in w.hosts["10.10.10.2"].services] == [80]
    assert orch._port_scanned_hosts(w) == {"10.10.10.2"}


def test_named_target_beyond_the_sweep_cap_is_port_scanned(monkeypatch):
    import orchestrator as orch
    _capture_agent(monkeypatch)
    _answering(monkeypatch, set())
    probed = _recording_probe(monkeypatch, {("10.20.1.200", 80)})
    w = WorldModel(scope=Scope.from_lines(["10.20.0.0/23"]))     # 510 hosts, cap 256
    orch._MISSIONS["t_named_beyond_cap"] = w
    orch.node_recon({"target": "10.20.1.200", "cycle": 0, "question": "", "max_cycles": 6},
                    {"configurable": {"thread_id": "t_named_beyond_cap"}})
    assert {h for h, _ in probed} == {"10.20.1.200"}
    assert [s.port for s in w.hosts["10.20.1.200"].services] == [80]


@pytest.mark.parametrize("outcome, alive", [
    (None, True),                               # connected: port open
    (ConnectionRefusedError(), True),           # RST: port closed, host present
    (TimeoutError(), False),                    # silent: nothing there (or everything dropped)
    (OSError(113, "No route to host"), False),  # unreachable
])
def test_host_answers_counts_a_refusal_as_alive(monkeypatch, outcome, alive):
    import orchestrator as orch

    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def _connect(addr, timeout=None):
        if outcome is not None:
            raise outcome
        return _Conn()

    monkeypatch.setattr(orch.socket, "create_connection", _connect)
    assert orch._host_answers("10.0.0.1", 445) is alive


def test_single_target_recon_still_focuses_the_agent_on_it(monkeypatch):
    import orchestrator as orch
    calls = _capture_agent(monkeypatch, raw="445/tcp open microsoft-ds")
    _answering(monkeypatch, {"10.10.10.1", "10.10.10.2"})
    # both with a common port open: no full-range escalation
    _recording_probe(monkeypatch, {("10.10.10.1", 22), ("10.10.10.2", 80)})
    w = WorldModel(scope=Scope.from_lines(["10.10.10.1/32", "10.10.10.2/32"]))
    orch._MISSIONS["t_single_target"] = w
    orch.node_recon({"target": "10.10.10.2", "cycle": 0, "question": "", "max_cycles": 6},
                    {"configurable": {"thread_id": "t_single_target"}})
    assert "10.10.10.2" in calls[1]["query"]
    # Raw-text back-stop still attributes to the explicit target.
    assert 445 in [s.port for s in w.hosts["10.10.10.2"].services]


def test_whole_scope_recon_tells_the_agent_which_hosts_were_silent(monkeypatch):
    import orchestrator as orch
    calls = _capture_agent(monkeypatch)
    _answering(monkeypatch, {"10.10.10.1"})
    _recording_probe(monkeypatch, {("10.10.10.1", 22)})
    w = WorldModel(scope=Scope.from_lines(["10.10.10.1/32", "10.10.10.2/32", "10.10.10.3/32"]))
    orch._MISSIONS["t_silent_ctx"] = w
    orch.node_recon({"target": "", "cycle": 0, "question": "", "max_cycles": 6},
                    {"configurable": {"thread_id": "t_silent_ctx"}})
    ctx = calls[0]["ctx"]
    assert "10.10.10.2" in ctx and "10.10.10.3" in ctx and "suspect_host" in ctx


def test_silent_host_list_in_the_prompt_is_truncated(monkeypatch):
    import orchestrator as orch
    calls = _capture_agent(monkeypatch)
    _answering(monkeypatch, {"10.10.10.1"})
    _recording_probe(monkeypatch, {("10.10.10.1", 22)})
    w = WorldModel(scope=Scope.from_lines(["10.10.10.0/26"]))     # 62 hosts, 61 silent
    orch._MISSIONS["t_silent_trunc"] = w
    orch.node_recon({"target": "", "cycle": 0, "question": "", "max_cycles": 6},
                    {"configurable": {"thread_id": "t_silent_trunc"}})
    ctx = calls[0]["ctx"]
    assert "(+29 more)" in ctx and "10.10.10.33" in ctx and "10.10.10.34" not in ctx


def test_whole_scope_beyond_the_sweep_cap_is_announced(monkeypatch, capsys):
    import orchestrator as orch
    _capture_agent(monkeypatch)
    w = WorldModel(scope=Scope.from_lines(["10.20.0.0/23"]))     # 510 hosts
    swept = _answering(monkeypatch, set(w.scope.hosts(max_hosts=1024)))
    # every host alive with SSH open: no full-range escalation
    probed = _recording_probe(monkeypatch, {(h, 22) for h in w.scope.hosts(max_hosts=1024)})
    orch._MISSIONS["t_whole_scope_cap"] = w
    orch.node_recon({"target": "", "cycle": 0, "question": "", "max_cycles": 6},
                    {"configurable": {"thread_id": "t_whole_scope_cap"}})
    assert len(swept) == orch._MAX_RECON_HOSTS
    assert len({h for h, _ in probed}) == orch._MAX_RECON_HOSTS
    out = capsys.readouterr().out
    assert f"more than {orch._MAX_RECON_HOSTS} hosts" in out and "10.20.0.1" in out


def test_host_answering_only_ping_is_port_scanned(monkeypatch):     # incident du 2026-11-20
    calls = _capture_agent(monkeypatch)
    _answering(monkeypatch, set(), icmp={"203.0.113.147"})
    _recording_probe(monkeypatch, {("203.0.113.147", 10428)})
    w = WorldModel(scope=Scope.from_lines(["203.0.113.147"]))
    _run_recon(w, "t_ping_only")
    assert [s.port for s in w.hosts["203.0.113.147"].services] == [10428]   # escalade 1-65535
    assert any("203.0.113.147" in c.get("query", "") for c in calls)


def test_host_answering_only_udp_is_port_scanned(monkeypatch):
    _capture_agent(monkeypatch)
    _answering(monkeypatch, set(), udp={"10.10.10.7"})
    probed = _recording_probe(monkeypatch, set())
    _run_recon(WorldModel(scope=Scope.from_lines(["10.10.10.7/32"])), "t_udp_only")
    assert ("10.10.10.7", 22) in probed


def test_nmap_pass_gets_only_the_silent_hosts(monkeypatch, capsys):
    import orchestrator as orch
    _capture_agent(monkeypatch)
    monkeypatch.setattr(orch, "_VERBOSE", True)
    _answering(monkeypatch, {"10.10.10.1"})
    nmap_calls = _nmap_pass(monkeypatch, up={"10.10.10.2"})
    probed = _recording_probe(monkeypatch, set())
    _run_recon(WorldModel(scope=Scope.from_lines(
        ["10.10.10.1/32", "10.10.10.2/32", "10.10.10.3/32"])), "t_nmap_silent")
    assert nmap_calls == [["10.10.10.2", "10.10.10.3"]]
    assert {h for h, _ in probed} == {"10.10.10.1", "10.10.10.2"}
    out = capsys.readouterr().out
    assert "Sweep: 2/3 host(s) answer (probes: 1, nmap: 1)." in out
    assert "10.10.10.2 alive (nmap)" in out and "10.10.10.1 alive (tcp/" in out


def test_nmap_pass_not_run_when_every_host_answers(monkeypatch, capsys):
    _capture_agent(monkeypatch)
    _answering(monkeypatch, {"10.10.10.1"})
    nmap_calls = _nmap_pass(monkeypatch)
    _recording_probe(monkeypatch, set())
    _run_recon(WorldModel(scope=Scope.from_lines(["10.10.10.1/32"])), "t_nmap_none")
    assert nmap_calls == []
    assert "nmap discovery pass on" not in capsys.readouterr().out


def test_nmap_pass_is_announced_before_it_runs(monkeypatch, capsys):
    import orchestrator as orch
    _capture_agent(monkeypatch)
    _answering(monkeypatch, set())
    seen = []
    monkeypatch.setattr(orch, "nmap_discover",
                        lambda hosts, tcp_ports, **kw: (seen.append(capsys.readouterr().out)
                                                        or (set(), None)))
    _recording_probe(monkeypatch, set())
    _run_recon(WorldModel(scope=Scope.from_lines(["10.10.10.1/32", "10.10.10.2/32"])),
               "t_nmap_announce")
    assert "[MISSION] nmap discovery pass on 2 silent host(s) — up to 3 min." in seen[0]


def test_nmap_pass_skip_is_announced_and_audited(monkeypatch, capsys):
    import scope as scope_mod
    from pathlib import Path
    _capture_agent(monkeypatch)
    _answering(monkeypatch, set())
    _nmap_pass(monkeypatch, skip="nmap not installed")
    _recording_probe(monkeypatch, set())
    _run_recon(WorldModel(scope=Scope.from_lines(["10.10.10.1/32"])), "t_nmap_skip")
    assert "nmap discovery pass skipped: nmap not installed" in capsys.readouterr().out
    assert ("DISCOVERY_SKIP | nmap pass: nmap not installed"
            in Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8"))


def test_icmp_unavailable_is_announced_and_tcp_udp_continue(monkeypatch, capsys):
    import orchestrator as orch
    _capture_agent(monkeypatch)
    _answering(monkeypatch, set(), udp={"10.10.10.1"}, icmp_ok=False)
    monkeypatch.setattr(orch, "_icmp_answers", _must_not_ping)   # lève AssertionError
    probed = _recording_probe(monkeypatch, set())
    _run_recon(WorldModel(scope=Scope.from_lines(["10.10.10.1/32"])), "t_no_icmp")
    assert "ICMP ping unavailable" in capsys.readouterr().out
    assert ("10.10.10.1", 22) in probed


def test_ports_named_in_the_request_join_the_discovery(monkeypatch):
    import orchestrator as orch
    _capture_agent(monkeypatch)
    _answering(monkeypatch, set())
    asked = []
    monkeypatch.setattr(orch, "_host_answers", lambda h, p, timeout=1.0: asked.append(p) or False)
    _recording_probe(monkeypatch, set())
    _run_recon(WorldModel(scope=Scope.from_lines(["10.10.10.1/32"])), "t_req_ports",
               question="audit port 10428")
    assert 10428 in asked and set(orch.DISCOVERY_TCP_PORTS) <= set(asked)


def test_named_target_counts_in_neither_counter(monkeypatch, capsys):
    _capture_agent(monkeypatch)
    _answering(monkeypatch, set())
    _recording_probe(monkeypatch, set())
    _run_recon(WorldModel(scope=Scope.from_lines(["10.10.10.1/32", "10.10.10.2/32"])),
               "t_named_count", target="10.10.10.2")
    assert "Sweep: 0/2 host(s) answer (probes: 0, nmap: 0)." in capsys.readouterr().out


def test_router_prompt_accepts_a_whole_scope_mission(monkeypatch):
    import orchestrator as orch
    seen = {}

    class _Resp:
        content = "autonomous_mission"

    class _FakeLLM:
        def invoke(self, prompt):
            seen["prompt"] = prompt
            return _Resp()

    monkeypatch.setattr(orch, "llm", _FakeLLM())
    assert orch.master_supervisor({"question": "audit the whole scope"}) == "autonomous_mission"
    assert "whole authorized scope" in seen["prompt"]


def test_empty_target_is_refused_not_defaulted_to_loopback():
    from tools.registry import _validate_target, tcp_port_check
    set_active_scope(Scope.from_lines(["127.0.0.1/32"]))
    with pytest.raises(ScopeError):
        _validate_target("")
    with pytest.raises(ScopeError):
        _validate_target("   ")
    out = tcp_port_check.invoke({"target": "", "port": 80})
    assert "refused" in out and "127.0.0.1:80" not in out


def _stub_author(monkeypatch):
    """Stub the LLM technique author: records the services it is asked about."""
    import orchestrator as orch
    import offense.catalog_author as author
    from catalog.loader import Technique
    authored = []

    def _author(svc, ctx, invoke, **kw):
        authored.append(svc)
        return Technique(id="llm.stub", name="n", domain="ad", service=svc, requires=set(),
                         tool="smbclient", command_template="smbclient -L //{target} -N",
                         success_signal="Sharename", provided_by="llm")

    monkeypatch.setattr(author, "author_technique", _author)
    monkeypatch.setattr(author, "persist_llm_technique", lambda tech, tid: None)
    monkeypatch.setattr(orch, "_rag_for_author", lambda svc, search=None: "")
    return authored


def test_unnamed_port_reaches_the_llm_author(monkeypatch):
    import orchestrator as orch
    calls = _capture_agent(monkeypatch)
    _answering(monkeypatch, set(), icmp={"203.0.113.147"})
    _recording_probe(monkeypatch, {("203.0.113.147", 10428)})
    monkeypatch.setattr(orch, "nmap_identify",
                        lambda pairs, **kw: ({("203.0.113.147", 10428): ("unknown", "")}, None))
    w = WorldModel(scope=Scope.from_lines(["203.0.113.147"]))
    _run_recon(w, "t_unknown_port")
    svc = w.hosts["203.0.113.147"].services[0]
    assert svc.name == "unknown-10428" and "nmap: unknown" in svc.version
    assert any("203.0.113.147:10428" in c.get("ctx", "") for c in calls)
    authored = _stub_author(monkeypatch)
    out = orch.node_decide({"discovered_services": []}, {"configurable": {"thread_id": "t_unknown_port"}})
    assert authored == ["unknown-10428"]
    assert [t["service"] for t in out["planned"]] == ["unknown-10428"]


def test_named_target_context_lists_the_known_services(monkeypatch):
    calls = _capture_agent(monkeypatch)
    _answering(monkeypatch, set())
    _recording_probe(monkeypatch, {("10.10.10.2", 80)})
    _run_recon(WorldModel(scope=Scope.from_lines(["10.10.10.2/32"])), "t_ctx_named", target="10.10.10.2")
    assert any("10.10.10.2:80/http" in c.get("ctx", "") for c in calls)


def test_known_services_in_the_agent_context_are_capped(monkeypatch):
    import orchestrator as orch
    monkeypatch.setattr(orch, "DEFAULT_RECON_PORTS", [1000 + i for i in range(40)])
    calls = _capture_agent(monkeypatch)
    _answering(monkeypatch, set())
    ports = {("10.10.10.2", 1000 + i) for i in range(40)}
    _recording_probe(monkeypatch, ports)
    _run_recon(WorldModel(scope=Scope.from_lines(["10.10.10.2/32"])), "t_ctx_cap",
               target="10.10.10.2")
    ctx = " ".join(c.get("ctx", "") for c in calls)
    assert "10.10.10.2:1031/" in ctx and "10.10.10.2:1032/" not in ctx
    assert "(+8 more)" in ctx
