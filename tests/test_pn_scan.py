"""Port scan without discovery (-Pn) of the in-scope hosts skipped by the sweep but
suspected alive: mentioned in collected data, or flagged by an agent."""

from scope import Scope
from state.world_model import WorldModel


def test_pn_candidates_are_unscanned_silent_in_scope_ips():
    import orchestrator as orch
    from state.world_model import Host
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_host("10.0.0.5")                                   # mentioned, silent → candidate
    w.add_host("10.0.0.6")
    orch._mark_port_scanned(w, ["10.0.0.6"], "sweep")        # already port-scanned
    w.add_service("10.0.0.7", 80, name="http")               # known service
    w.add_host("192.168.9.9")                                # out of scope
    w.hosts["dc01.corp.local"] = Host(ip="dc01.corp.local", in_scope=True)  # a name, not an IP
    assert orch.pn_candidates(w) == ["10.0.0.5"]
    assert orch._port_scanned_hosts(w) == {"10.0.0.6"}
    assert orch._port_scanned_hosts(w, ("pn",)) == set()


def test_pn_candidates_skip_network_and_broadcast_addresses():
    import orchestrator as orch
    # "hosts allow = 10.0.0.0/24", "brd 10.0.0.255": common in retrieved data, not hosts.
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24", "10.0.1.0/32"]))
    for ip in ("10.0.0.0", "10.0.0.5", "10.0.0.255", "10.0.1.0"):
        w.add_host(ip)
    assert orch.pn_candidates(w) == ["10.0.0.5", "10.0.1.0"]   # a /32 entry is a host


def test_pn_candidates_recheck_the_current_scope():
    import orchestrator as orch
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_host("10.0.0.5")                                    # flagged in_scope under the old scope
    w.scope = Scope.from_lines(["10.9.9.0/24"])               # start_mission re-applies a new scope
    assert orch.pn_candidates(w) == []


def test_pn_scan_announces_the_batch_before_probing():
    import orchestrator as orch
    w = _world_with_mentions("10.0.0.9")
    announced = []

    def _probe(h, p):
        assert announced == [["10.0.0.9"]]                    # announced before the first probe
        return p == 22
    orch.pn_scan_suspects(w, _probe, announce=lambda batch: announced.append(list(batch)))
    assert announced == [["10.0.0.9"]]


def test_pn_scan_uses_the_given_ports():
    import orchestrator as orch
    w = _world_with_mentions("10.0.0.9")
    probed = []

    def _probe(h, p):
        probed.append(p)
        return p == 22
    orch.pn_scan_suspects(w, _probe, ports=list(range(1, 65536)))
    assert len(probed) == 65535                               # full range asked: no shortcut


def _world_with_mentions(*ips):
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    for ip in ips:
        w.add_host(ip)
    return w


def test_pn_scan_finds_a_service_on_a_mentioned_silent_host():
    import orchestrator as orch
    w = _world_with_mentions("10.0.0.9")
    scanned, skipped = orch.pn_scan_suspects(w, lambda h, p: (h, p) == ("10.0.0.9", 445))
    assert (scanned, skipped) == (["10.0.0.9"], [])
    assert [s.port for s in w.hosts["10.0.0.9"].services] == [445]
    assert orch._port_scanned_hosts(w, ("pn",)) == {"10.0.0.9"}


def test_pn_scan_escalates_to_the_full_range_on_a_still_silent_host():
    import orchestrator as orch
    w = _world_with_mentions("10.0.0.9")
    probed = []

    def _probe(h, p):
        probed.append((h, p))
        return False
    orch.pn_scan_suspects(w, _probe)
    assert len(probed) == len(orch.DEFAULT_RECON_PORTS) + 65535
    assert {h for h, _ in probed} == {"10.0.0.9"}


def test_pn_scan_is_capped_and_announces_the_rest_once():
    import orchestrator as orch
    w = _world_with_mentions(*[f"10.0.0.{i}" for i in range(10, 20)])
    probe = lambda h, p: p == 22             # noqa: E731 - every host alive: no escalation
    scanned, skipped = orch.pn_scan_suspects(w, probe, limit=8)
    assert scanned == [f"10.0.0.{i}" for i in range(10, 18)]
    assert skipped == ["10.0.0.18", "10.0.0.19"]
    assert orch.pn_scan_suspects(w, probe, limit=8) == ([], [])   # nothing rescanned/re-announced


def test_pn_budget_spans_cycles():
    import orchestrator as orch
    w = _world_with_mentions(*[f"10.0.0.{i}" for i in range(10, 15)])
    probe = lambda h, p: p == 22             # noqa: E731
    assert orch.pn_scan_suspects(w, probe, limit=8) == ([f"10.0.0.{i}" for i in range(10, 15)], [])
    for i in range(15, 20):
        w.add_host(f"10.0.0.{i}")
    scanned, skipped = orch.pn_scan_suspects(w, probe, limit=8)
    assert scanned == ["10.0.0.15", "10.0.0.16", "10.0.0.17"]
    assert skipped == ["10.0.0.18", "10.0.0.19"]


def _integrate_world(monkeypatch, tmp_path, thread_id):
    """World where .5 was swept (no service) and an execution report on .5 is integrated."""
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    w.add_host("10.0.0.5")
    orch._mark_port_scanned(w, ["10.0.0.5"], "sweep")
    orch._MISSIONS[thread_id] = w
    probed = []

    def _probe(h, p, timeout=1.0):
        probed.append((h, p))
        return (h, p) == ("10.0.0.9", 445)
    monkeypatch.setattr(orch, "_port_open", _probe)
    monkeypatch.setattr(orch, "_http_name", lambda h, p: None)
    return w, probed


def test_node_integrate_pn_scans_a_host_named_in_an_execution_output(monkeypatch, tmp_path):
    import orchestrator as orch
    import scope as scope_mod
    from pathlib import Path
    w, probed = _integrate_world(monkeypatch, tmp_path, "t_pn_int")
    # .5 recorded "sweep" WITHOUT service: only .9's new smb service can make the route continue.
    reports = [{"technique": "x.read", "host": "10.0.0.5", "service": "smb", "port": 445,
                "inputs_fp": "", "status": "done",
                "detail": "backup.conf: db_host = 10.0.0.9 / gw 192.168.50.3"}]
    out = orch.node_integrate({"planned": [], "execution_reports": reports, "cycle": 0},
                              {"configurable": {"thread_id": "t_pn_int"}})
    assert [s.port for s in w.hosts["10.0.0.9"].services] == [445]
    assert not any(h == "192.168.50.3" for h, _ in probed)          # out of scope: never probed
    audit = Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8")
    assert "PN_SCAN | 10.0.0.9 (mention)" in audit
    assert "-Pn: 1 suspected host(s) scanned" in out["final_response"]
    assert orch.route_after_integrate({**out, "thread_id": "t_pn_int", "max_cycles": 6}) == "continue"


def test_node_integrate_announces_the_pn_scan_before_it_runs(monkeypatch, tmp_path):
    import orchestrator as orch
    w, _ = _integrate_world(monkeypatch, tmp_path, "t_pn_announce")
    printed = []
    monkeypatch.setattr(orch, "print", lambda *a, **k: printed.append(" ".join(map(str, a))),
                        raising=False)
    seen_at_first_probe = []

    def _probe(h, p, timeout=1.0):
        if not seen_at_first_probe:
            seen_at_first_probe.append(list(printed))
        return (h, p) == ("10.0.0.9", 445)
    monkeypatch.setattr(orch, "_port_open", _probe)
    w.add_host("10.0.0.9")
    orch.node_integrate({"planned": [], "execution_reports": [], "cycle": 0},
                        {"configurable": {"thread_id": "t_pn_announce"}})
    before = " ".join(seen_at_first_probe[0])
    assert "-Pn scan of 1 host(s) suspected alive: 10.0.0.9 (mention)" in before
    assert "min" in before                                     # rough time bound shown upfront


def test_node_integrate_pn_scan_follows_a_full_scan_request(monkeypatch, tmp_path):
    import orchestrator as orch
    w, probed = _integrate_world(monkeypatch, tmp_path, "t_pn_full")
    w.add_host("10.0.0.9")
    orch.node_integrate({"planned": [], "execution_reports": [], "cycle": 0,
                         "question": "scan complet de tout le périmètre"},
                        {"configurable": {"thread_id": "t_pn_full"}})
    assert sum(1 for h, _ in probed if h == "10.0.0.9") == 65535


def test_report_finding_documents_suspect_host():
    from tools.registry import make_report_finding_tool
    tool = make_report_finding_tool(WorldModel(scope=Scope.from_lines(["10.0.0.0/24"])))
    assert "suspect_host" in tool.description


def test_agent_flag_triggers_a_pn_scan_traced_as_agent(monkeypatch, tmp_path):
    import orchestrator as orch
    import scope as scope_mod
    import tools.registry as reg
    from pathlib import Path
    # The tool audits through tools.registry.AUDIT_LOG: never the operator's real audit.log.
    monkeypatch.setattr(reg, "AUDIT_LOG", str(tmp_path / "registry-audit.log"))
    w, _probed = _integrate_world(monkeypatch, tmp_path, "t_pn_agent")
    reg.make_report_finding_tool(w).invoke({"kind": "suspect_host", "host": "10.0.0.9",
                                            "detail": "nmap: Host seems down, try -Pn"})
    orch.node_integrate({"planned": [], "execution_reports": [], "cycle": 0},
                        {"configurable": {"thread_id": "t_pn_agent"}})
    assert [s.port for s in w.hosts["10.0.0.9"].services] == [445]
    audit = Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8")
    tool_audit = Path(reg.AUDIT_LOG).read_text(encoding="utf-8")
    assert "PN_SCAN | 10.0.0.9 (agent)" in audit
    assert "FINDING | suspect_host host=10.0.0.9" in tool_audit
    # the agent's free text never reaches either audit
    assert "Host seems down" not in audit and "Host seems down" not in tool_audit


def test_node_integrate_identifies_services_after_the_pn_scan(monkeypatch, tmp_path):
    import orchestrator as orch
    seen = []
    monkeypatch.setattr(orch, "identify_services", lambda world, **kw: seen.append(world) or [])
    w, _ = _integrate_world(monkeypatch, tmp_path, "t_pn_identify")
    reports = [{"technique": "x.read", "host": "10.0.0.5", "service": "smb", "port": 445,
                "inputs_fp": "", "status": "done", "detail": "db_host = 10.0.0.9"}]
    orch.node_integrate({"planned": [], "execution_reports": reports, "cycle": 0},
                        {"configurable": {"thread_id": "t_pn_identify"}})
    assert seen == [w]
