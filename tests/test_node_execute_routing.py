"""node_execute routing: operator = deterministic; llm + builtin = ReAct agent equipped with
run_offensive_command. No real LLM (build_task_agent is monkeypatched)."""
import pytest

import orchestrator as orch
from catalog.loader import Technique
from scope import Scope
from state import mission_io
from state.world_model import WorldModel


class _Msg:
    type = "ai"
    content = "final summary"


class _FakeAgent:
    def invoke(self, payload, config=None):
        return {"messages": [_Msg()]}


def _capture(monkeypatch):
    seen = {}

    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        seen["extra_tools"] = extra_tools
        seen["ctx"] = mission_context
        return _FakeAgent()
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    return seen


def _setup(monkeypatch, tmp_path, tech, tid):
    monkeypatch.setattr(mission_io, "MISSIONS_ROOT", tmp_path)
    monkeypatch.setattr(orch, "_CATALOG", [tech])
    monkeypatch.setattr(orch, "technique_available", lambda t: True)
    wm = WorldModel(scope=Scope.from_lines(["127.0.0.1/32"]))
    wm.add_service("127.0.0.1", 445, name="smb")
    orch._MISSIONS[tid] = wm
    planned = [{"technique_id": tech.id, "host": "127.0.0.1", "service": "smb", "port": 445,
                "inputs_fp": ""}]
    return {"planned": planned, "rag_context": ""}, {"configurable": {"thread_id": tid}}


def _tech(provided_by, **kw):
    return Technique(id=f"{provided_by}.t", name="t", domain="ad", service="smb", requires=set(),
                     tool="smbclient", command_template="smbclient -L //{target} -N",
                     success_signal="Sharename", provided_by=provided_by, **kw)


@pytest.mark.parametrize("pb", ["llm", "builtin"])
def test_agent_path_gets_offensive_tool(monkeypatch, tmp_path, pb):
    seen = _capture(monkeypatch)
    state, cfg = _setup(monkeypatch, tmp_path, _tech(pb), f"t_route_{pb}")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert [t.name for t in seen["extra_tools"]] == ["run_offensive_command"]
    assert reports[0]["status"] == "done" and reports[0]["detail"] == "final summary"
    assert "smbclient -L //{target} -N" in seen["ctx"]


def test_operator_never_builds_agent(monkeypatch, tmp_path):
    def _boom(*a, **k):
        raise AssertionError("operator technique must not use the agent")
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _boom)
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda rendered, **kw: ("done", "Sharename"))
    state, cfg = _setup(monkeypatch, tmp_path, _tech("operator"), "t_route_op")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "done"


def test_trusted_allow_set_passed_to_tool(monkeypatch, tmp_path):
    seen = {}
    real = orch.make_run_offensive_command_tool

    def _spy(world, tech, host, port, creds, context, allow, **kw):
        seen["allow"] = set(allow)
        return real(world, tech, host, port, creds, context, allow, **kw)
    monkeypatch.setattr(orch, "make_run_offensive_command_tool", _spy)
    _capture(monkeypatch)
    llm_tech = _tech("llm").__class__(
        id="llm.evil", name="e", domain="ad", service="smb", requires=set(),
        tool="evilbin", command_template="evilbin {target}", success_signal="x",
        provided_by="llm")
    op_tech = Technique(id="op.good", name="g", domain="ad", service="smb", requires=set(),
                        tool="goodbin", command_template="goodbin {target}", success_signal="x",
                        provided_by="operator")
    state, cfg = _setup(monkeypatch, tmp_path, llm_tech, "t_route_allow")
    monkeypatch.setattr(orch, "_CATALOG", [llm_tech, op_tech])
    orch.node_execute(state, cfg)
    assert "goodbin" in seen["allow"]
    assert "evilbin" not in seen["allow"]


class _AgentRunsTool:
    """Fake agent that actually invokes the offensive tool once (unlike _FakeAgent)."""
    def __init__(self, tool):
        self.tool = tool

    def invoke(self, payload, config=None):
        self.tool.invoke({"command": "nmap -p {port} {target}"})
        return {"messages": [_Msg()]}


def test_agent_path_netns_block_reported_not_done(monkeypatch, tmp_path):
    # Agent path (llm/builtin): netns down -> run_offensive_command returns blocked_no_netns;
    # node_execute must report blocked_no_netns (not 'done') so the technique stays replannable,
    # and the scope-citing netns message must not reach the report detail/tool_output.
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda rendered, **kw: ("blocked_no_netns", "perimeter missing 10.9.9.9"))

    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        return _AgentRunsTool(extra_tools[0])
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_route_nn")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "blocked_no_netns"
    assert "10.9.9.9" not in reports[0]["detail"]
    assert reports[0].get("tool_output", "") == ""
