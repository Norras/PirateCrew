"""Le VRAI create_react_agent + l'outil run_offensive_command + recursion_limit, avec un faux
modele de chat deterministe (aucun LLM, aucun reseau) et un `execute` injecte."""
import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

import scope
import tools.registry as reg
import orchestrator as orch
from agents.dynamic_agent import build_task_agent
from catalog.loader import Technique
from scope import Scope
from state.world_model import WorldModel


class ToolCallingFake(BaseChatModel):
    """Emet `n_calls` appels a run_offensive_command, puis une reponse finale."""
    n_calls: int = 2
    seen: int = 0

    @property
    def _llm_type(self):
        return "fake-tool-caller"

    def bind_tools(self, tools, **kw):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kw):
        self.seen += 1
        if self.seen <= self.n_calls:
            msg = AIMessage(content="", tool_calls=[{
                "name": "run_offensive_command",
                "args": {"command": "nmap -p {port} {target}"},
                "id": f"call{self.seen}"}])
        else:
            msg = AIMessage(content="fini")
        return ChatResult(generations=[ChatGeneration(message=msg)])


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    log = str(tmp_path / "audit.log")
    monkeypatch.setattr(reg, "AUDIT_LOG", log)
    monkeypatch.setattr(scope, "AUDIT_LOG", log)


def _setup(n_calls, max_attempts):
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    tech = Technique(id="t1", name="t1", domain="recon", service="smb", requires=set(),
                     tool="nmap", command_template="", success_signal="",
                     provided_by="builtin", opens_session=False)
    calls = []

    def fake_execute(rendered, timeout=120, **kw):
        calls.append(rendered)
        return ("done", "ok output")

    tool = orch.make_run_offensive_command_tool(
        wm, tech, "10.10.10.5", 445, [], {}, {"nmap"},
        max_attempts=max_attempts, execute=fake_execute)
    model = ToolCallingFake(n_calls=n_calls)
    agent = build_task_agent("network", wm, "ctx", extra_tools=[tool], model=model)
    return wm, agent, calls


def _run(agent, attempts):
    return agent.invoke({"messages": [("user", "go")]},
                        config={"recursion_limit": 6 * attempts + 12})   # R6: mirrors node_execute


def test_real_react_two_calls_then_stop():
    wm, agent, calls = _setup(n_calls=2, max_attempts=3)
    result = _run(agent, 3)
    assert result["messages"][-1].content == "fini"
    assert len(calls) == 2
    assert all("10.10.10.5" in c and "445" in c for c in calls)
    ev = [e for e in wm.evidence if e.get("phase") == "execute"]
    assert len(ev) == 2


def test_real_react_budget_enforced_under_loop():
    wm, agent, calls = _setup(n_calls=5, max_attempts=2)
    result = _run(agent, 5)
    assert len(calls) == 2
    tool_msgs = [str(m.content) for m in result["messages"] if getattr(m, "type", "") == "tool"]
    assert len(tool_msgs) == 5
    assert sum("No attempts left" in t for t in tool_msgs) == 3
    assert len([e for e in wm.evidence if e.get("phase") == "execute"]) == 2
