from scope import Scope
from state.world_model import WorldModel
from orchestrator import explore_services


def _world():
    return WorldModel(scope=Scope.from_lines(["10.0.0.1/32"]))


def _world_with_service(host, port, name):
    w = _world()
    w.add_service(host, port, name=name)
    return w


class _AgentStub:            # forme attendue par explore_services
    def invoke(self, _msgs): return {"messages": [type("M", (), {"content": "ok"})()]}


def test_explore_targets_named_web_service_without_vector():
    w = _world_with_service("10.0.0.1", 80, "http")
    calls = []
    explore_services(w, make_agent=lambda domain, world, ctx: calls.append(domain) or _AgentStub())
    assert calls == ["web"]


def test_explore_once_per_mission():
    w = _world_with_service("10.0.0.1", 80, "http")
    calls = []
    agent = lambda *a: calls.append(a) or _AgentStub()
    explore_services(w, make_agent=agent)
    explore_services(w, make_agent=agent)   # 2e passe : service déjà tracé "explore"
    assert len(calls) == 1


def test_explore_non_web_is_noop():
    w = _world_with_service("10.0.0.1", 445, "smb")
    calls = []
    explore_services(w, make_agent=lambda *a: calls.append(a) or _AgentStub())
    assert calls == []


def test_explore_survives_agent_exception():
    w = _world_with_service("10.0.0.1", 80, "http")
    class _Raise:
        def invoke(self, _msgs): raise RuntimeError("x")
    explore_services(w, make_agent=lambda *a: _Raise())   # ne doit PAS propager


def test_explore_survives_make_agent_exception():
    w = _world_with_service("10.0.0.1", 80, "http")
    def boom(*a): raise RuntimeError("x")
    explore_services(w, make_agent=boom)


def test_explore_skips_service_with_vectors():
    w = _world_with_service("10.0.0.1", 80, "http")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "p.php?id=1", param="id")
    calls = []
    explore_services(w, make_agent=lambda *a: calls.append(a) or _AgentStub())
    assert calls == []
