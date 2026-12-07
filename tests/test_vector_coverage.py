"""Couverture : rendu des vecteurs dans node_execute (garde-fous réels) et câblage de
explore_services (fail-closed, erreurs capturées, appel depuis recon ET integrate)."""
import pytest

from scope import Scope, set_active_scope
from state.world_model import WorldModel
from catalog.loader import Technique

_TPL = "curl -s http://{target}:{port}/{path}?{param}=1"


def _vector_tech(template=_TPL):
    return Technique(id="op.vec", name="v", domain="web", service="http", requires=set(),
                     tool="curl", command_template=template, success_signal="ok",
                     provided_by="operator")


def _run_execute(monkeypatch, tmp_path, tid, context, template=_TPL):
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    set_active_scope(Scope.from_lines(["127.0.0.1/32"]))
    calls = []
    # Espion au niveau du runner réel : les garde-fous restent ceux de production.
    monkeypatch.setattr("offense.netns.run_isolated",
                        lambda argv, timeout=120: calls.append(argv) or "OUT")
    monkeypatch.setattr(orch, "_CATALOG", [_vector_tech(template)])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 80, name="http")
    orch._MISSIONS[tid] = wm
    task = {"technique_id": "op.vec", "host": "127.0.0.1", "service": "http", "port": 80,
            "inputs_fp": "fp"}
    if context is not None:
        task["context"] = context
    out = orch.node_execute({"planned": [task], "rag_context": ""},
                            {"configurable": {"thread_id": tid}})
    return out["execution_reports"][0], calls


@pytest.mark.parametrize("ctx", [
    {"path": "p.php?x=1&y=2", "param": "x"},      # & dans le chemin
    {"path": "p.php", "param": "x;id"},           # ; dans le paramètre
    {"path": "a$(id).php", "param": "x"},         # $( dans le chemin
    {"path": "a`id`.php", "param": "x"},          # backtick
])
def test_vector_metachar_blocked_runner_never_called(monkeypatch, tmp_path, ctx):
    report, calls = _run_execute(monkeypatch, tmp_path, "t_vec_meta", ctx)
    assert calls == []                      # le runner n'est JAMAIS appelé
    assert report["status"] == "blocked_shell_meta"


def test_vector_space_rejected_by_shared_validator():
    # L'espace n'est pas un métacaractère shell : il est refusé en amont, à l'entrée du vecteur.
    from state.world_model import vector_rejection_reason
    assert vector_rejection_reason("a b.php", "x")
    assert vector_rejection_reason("p.php", "x y")


@pytest.mark.xfail(strict=True, reason="lacune connue : node_execute ne revalide pas le contexte, "
                   "un espace n'est pas un métacaractère et scinde l'argv (garde-fou amont seul)")
def test_vector_space_in_context_blocked_at_execute(monkeypatch, tmp_path):
    report, calls = _run_execute(monkeypatch, tmp_path, "t_vec_space",
                                 {"path": "a b.php", "param": "x"})
    assert calls == [] and report["status"].startswith("blocked")


def test_vector_clean_context_reaches_runner(monkeypatch, tmp_path):
    # Témoin positif : le même gabarit avec un vecteur sain s'exécute (le test ci-dessus
    # bloque donc bien à cause du contenu, pas d'un défaut de câblage).
    report, calls = _run_execute(monkeypatch, tmp_path, "t_vec_ok",
                                 {"path": "p.php", "param": "x"})
    assert report["status"] == "done" and len(calls) == 1


def test_vector_template_without_context_is_blocked_missing_input(monkeypatch, tmp_path):
    report, calls = _run_execute(monkeypatch, tmp_path, "t_vec_noctx", None)
    assert calls == []
    assert report["status"] == "blocked_missing_input"
    assert "path" in report["detail"]


# ----- explore_services -----

def _world(host="10.0.0.1", scope="10.0.0.1/32", port=80, name="http"):
    w = WorldModel(scope=Scope.from_lines([scope]))
    w.add_service(host, port, name=name)
    return w


class _Stub:
    def invoke(self, _msgs, config=None):
        return {"messages": [type("M", (), {"content": "ok"})()]}


def test_explore_out_of_scope_host_not_explored(monkeypatch):
    from orchestrator import explore_services
    w = _world(host="192.168.9.9")           # hors périmètre
    calls = []
    assert explore_services(w, make_agent=lambda *a: calls.append(a) or _Stub()) == []
    assert calls == []


def test_explore_non_ip_hostname_not_explored():
    from orchestrator import explore_services
    w = _world(host="evil.example.com")      # nom, pas un littéral IP
    calls = []
    assert explore_services(w, make_agent=lambda *a: calls.append(a) or _Stub()) == []
    assert calls == []


def test_explore_agent_exception_traced_in_evidence_and_returned():
    from orchestrator import explore_services
    w = _world()

    class _Raise:
        def invoke(self, _msgs, config=None): raise RuntimeError("boom")

    done = explore_services(w, make_agent=lambda *a: _Raise())
    assert done == [("10.0.0.1", 80, "http")]
    assert any(e.get("kind") == "explore" and e.get("host") == "10.0.0.1" and e.get("port") == 80
               for e in w.evidence)
    assert any(str(e.get("raw", "")).startswith("(explore error:") for e in w.evidence)


def test_explore_agent_returning_empty_dict_is_captured():
    from orchestrator import explore_services
    w = _world()

    class _Empty:
        def invoke(self, _msgs, config=None): return {}     # result["messages"] -> KeyError

    done = explore_services(w, make_agent=lambda *a: _Empty())
    assert done == [("10.0.0.1", 80, "http")]
    assert any(e.get("kind") == "explore" for e in w.evidence)
    assert any(str(e.get("raw", "")).startswith("(explore error: KeyError") for e in w.evidence)


def test_node_recon_and_node_integrate_both_call_explore_services(monkeypatch, tmp_path):
    import orchestrator as orch
    from state import mission_io
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)

    class _Msg:
        content = "OK (fake)"

    class _Fake:
        def invoke(self, _, config=None): return {"messages": [_Msg()]}

    monkeypatch.setattr("agents.dynamic_agent.build_task_agent",
                        lambda domain, world=None, mission_context="", **_kw: _Fake())
    monkeypatch.setattr(orch, "_host_answers", lambda h, p, timeout=1.0: False)
    monkeypatch.setattr(orch, "_icmp_answers", lambda h, timeout=1.0: False)
    monkeypatch.setattr(orch, "_udp_answers", lambda h, p, d, timeout=1.0: False)
    monkeypatch.setattr(orch, "_icmp_available", lambda: True)
    monkeypatch.setattr(orch, "nmap_discover", lambda hosts, tcp_ports, **kw: (set(), None))
    monkeypatch.setattr(orch, "_port_open", lambda h, p, timeout=1.0: False)
    seen = []
    monkeypatch.setattr(orch, "explore_services",
                        lambda world, *a, **k: seen.append(world) or [])
    w = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    orch._MISSIONS["t_wire"] = w
    cfg = {"configurable": {"thread_id": "t_wire"}}
    orch.node_recon({"target": "127.0.0.1", "cycle": 0, "question": "", "max_cycles": 6}, cfg)
    assert seen == [w]
    orch.node_integrate({"planned": [], "execution_reports": [], "cycle": 0}, cfg)
    assert seen == [w, w]
