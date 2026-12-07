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


def test_tech_timeout_helper_defaults_and_ignores_llm():
    # C2a: per-technique deadline. operator/builtin may set timeout_s; the llm author never does
    # (a hung tool would stay open as long as it liked). Missing timeout_s -> 120 s default.
    assert orch._tech_timeout(_tech("operator", timeout_s=300)) == 300
    assert orch._tech_timeout(_tech("builtin", timeout_s=240)) == 240
    assert orch._tech_timeout(_tech("operator")) == 120            # no timeout_s -> default
    assert orch._tech_timeout(_tech("llm", timeout_s=600)) == 120  # llm field ignored


def test_operator_path_passes_per_technique_timeout(monkeypatch, tmp_path):
    # C2a: node_execute's operator (deterministic) path passes the technique's deadline to the executor.
    seen = {}
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda rendered, **kw: seen.update(kw) or ("done", "Sharename"))
    state, cfg = _setup(monkeypatch, tmp_path, _tech("operator", timeout_s=300), "t_op_timeout")
    orch.node_execute(state, cfg)
    assert seen.get("timeout") == 300


@pytest.mark.parametrize("pb", ["llm", "builtin"])
def test_agent_path_gets_offensive_tool(monkeypatch, tmp_path, pb):
    # Wiring + happy path: the agent receives run_offensive_command and the template in
    # its context; when it runs a command that COMPLETES, the report is 'done'.
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda rendered, **kw: ("done", "Sharename"))
    seen = {}

    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        seen["extra_tools"] = extra_tools
        seen["ctx"] = mission_context
        return _AgentRunsTool(extra_tools[0], command="smbclient -L //{target} -N")
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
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
    # The allow set handed to run_offensive_command is the TRUSTED set: it contains the operator
    # technique's binary (goodbin) but NOT an arbitrary binary no trusted technique declares
    # (evilbin). The llm technique runs an allowlisted tool (smbclient) so it clears the A3
    # pre-check and reaches the agent — an llm tool never widens the barrier on its own.
    seen = {}
    real = orch.make_run_offensive_command_tool

    def _spy(world, tech, host, port, creds, context, allow, **kw):
        seen["allow"] = set(allow)
        return real(world, tech, host, port, creds, context, allow, **kw)
    monkeypatch.setattr(orch, "make_run_offensive_command_tool", _spy)
    _capture(monkeypatch)
    llm_tech = Technique(id="llm.smb", name="e", domain="ad", service="smb", requires=set(),
                         tool="smbclient", command_template="smbclient -L //{target} -N",
                         success_signal="x", provided_by="llm")
    op_tech = Technique(id="op.good", name="g", domain="ad", service="smb", requires=set(),
                        tool="goodbin", command_template="goodbin {target}", success_signal="x",
                        provided_by="operator")
    state, cfg = _setup(monkeypatch, tmp_path, llm_tech, "t_route_allow")
    monkeypatch.setattr(orch, "_CATALOG", [llm_tech, op_tech])
    orch.node_execute(state, cfg)
    assert "goodbin" in seen["allow"]      # operator technique's binary is trusted
    assert "evilbin" not in seen["allow"]  # a binary no trusted technique declares is absent


class _AgentRunsTool:
    """Fake agent that actually invokes the offensive tool once (unlike _FakeAgent)."""
    def __init__(self, tool, command="nmap -p {port} {target}"):
        self.tool = tool
        self.command = command

    def invoke(self, payload, config=None):
        self.tool.invoke({"command": self.command})
        return {"messages": [_Msg()]}


def test_llm_tool_not_allowed_blocks_before_agent(monkeypatch, tmp_path):
    # A3 pre-check (llm only): a technique whose binary is neither trusted nor operator-authorised
    # is blocked BEFORE the agent is built — reported blocked_tool_not_allowed (deny=False for a
    # plain unknown binary), and build_task_agent is never called.
    def _boom(*a, **k):
        raise AssertionError("agent must not be built for a not-allowed llm tool")
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _boom)
    llm_tech = Technique(id="llm.hydra", name="h", domain="network", service="smb", requires=set(),
                         tool="hydra", command_template="hydra -l x {target} smb",
                         success_signal="x", provided_by="llm")
    state, cfg = _setup(monkeypatch, tmp_path, llm_tech, "t_pre_na")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "blocked_tool_not_allowed"
    assert reports[0]["tool"] == "hydra" and reports[0]["deny"] is False


def test_builtin_empty_template_not_blocked_by_precheck(monkeypatch, tmp_path):
    # The A3 pre-check is llm-ONLY. A builtin technique with an empty template / a Python-tool
    # (which classify_binary would call 'invalid') must still reach the agent — never be set
    # aside by the pre-check (Review Focus / advisor pt 4).
    built = {"v": False}

    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        built["v"] = True
        return _FakeAgent()
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    bt = Technique(id="builtin.web", name="w", domain="web", service="smb", requires=set(),
                   tool="", command_template="", success_signal="x", provided_by="builtin")
    state, cfg = _setup(monkeypatch, tmp_path, bt, "t_pre_builtin")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert built["v"] is True                                   # reached the agent
    assert reports[0]["status"] != "blocked_tool_not_allowed"


def test_done_requires_a_real_command_not_just_bookkeeping(monkeypatch, tmp_path):
    # R10/RF5 (review I1): an agent that only calls the mandatory bookkeeping tools
    # (scope_check/report_finding/log_audit_event) and never runs an offensive command must NOT be
    # reported 'done' — those tools execute nothing. The base agent prompt tells it to call
    # scope_check, so this is reachable in normal operation.
    class _BookkeepingOnlyAgent:
        def invoke(self, payload, config=None):
            return {"messages": [
                type("T", (), {"type": "tool", "name": "scope_check", "content": "in-scope: 127.0.0.1"})(),
                type("T", (), {"type": "tool", "name": "report_finding", "content": "Finding recorded: note"})(),
                type("A", (), {"type": "ai", "content": "I checked scope and recorded a note."})()]}
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent",
                        lambda domain, world=None, mission_context="", *, extra_tools=None, model=None:
                        _BookkeepingOnlyAgent())
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_bookkeep")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "not_executed"   # nothing offensive ran
    assert reports[0]["tool_output"] == ""           # bookkeeping output is not real tool output


def test_sentinel_replaced_by_tool_output_summary(monkeypatch, tmp_path):
    # R6: the agent hit its step limit and returned LangGraph's sentinel as the final message, but
    # a command DID complete -> the report detail summarises the tool output, never the bare sentinel.
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda rendered, **kw: ("done", "SMB shares: ADMIN$"))
    sentinel = orch._REACT_RECURSION_SENTINEL

    class _SentinelAgent:
        def __init__(self, tool):
            self.tool = tool

        def invoke(self, payload, config=None):
            self.tool.invoke({"command": "smbclient -L //{target} -N"})   # a real completed command
            return {"messages": [
                type("T", (), {"type": "tool", "content": "SMB shares: ADMIN$"})(),
                type("A", (), {"type": "ai", "content": sentinel})()]}
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent",
                        lambda domain, world=None, mission_context="", *, extra_tools=None, model=None:
                        _SentinelAgent(extra_tools[0]))
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_sentinel")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["detail"].strip() != sentinel      # not the bare sentinel
    assert "ADMIN$" in reports[0]["detail"]               # summarised from the tool output
    assert reports[0]["status"] == "done"                # a command completed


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


def test_agent_ctx_lists_allowed_bins(monkeypatch, tmp_path):
    # A4: the agent's context advertises which binaries are executable (the allowlist). The llm
    # technique uses an allowlisted tool (smbclient) so it clears the A3 pre-check.
    seen = _capture(monkeypatch)
    state, cfg = _setup(monkeypatch, tmp_path, _tech("llm"), "t_ctx_allow")
    orch.node_execute(state, cfg)
    assert "smbclient" in seen["ctx"]
    assert "allowlist" in seen["ctx"].lower() or "allowed binaries" in seen["ctx"].lower()


def test_not_executed_detail_counts_guardrail_blocks():
    # C7: commands were submitted then blocked by a guardrail (out-of-scope / shell-meta /
    # destructive); the honest detail counts them by class instead of claiming nothing ran.
    detail = orch._not_executed_detail(
        {"statuses": ["blocked_out_of_scope", "blocked_out_of_scope", "blocked_shell_meta"]})
    assert "no command was launched" not in detail
    assert "blocked_out_of_scope×2" in detail and "blocked_shell_meta×1" in detail


def test_not_executed_detail_mixes_refusals_blocks_and_errors():
    # C7: blocks are counted alongside refusals and execution errors.
    detail = orch._not_executed_detail(
        {"refusals": ["fields"], "statuses": ["error", "blocked_destructive"]})
    assert "refused" in detail and "execution error" in detail
    assert "blocked_destructive×1" in detail and "no command was launched" not in detail


def test_not_executed_detail_no_command_when_nothing_ran():
    # Preserved branch: still honest when truly nothing was submitted (no statuses, no refusals).
    assert "no command was launched" in orch._not_executed_detail({})


def test_agent_path_no_command_is_not_executed(monkeypatch, tmp_path):
    # The agent produced a summary but never called run_offensive_command: nothing ran,
    # so the honest report is 'not_executed' (R10) — never 'done'.
    _capture(monkeypatch)   # _FakeAgent invokes no tool
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_route_nocmd")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "not_executed"
    assert "no command" in reports[0]["detail"].lower()


def test_agent_path_all_refused_is_not_executed(monkeypatch, tmp_path):
    # Every tool call was refused (binary outside the allowlist): nothing executed, so the
    # report is 'not_executed' and the detail accounts for the refusal(s).
    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        return _AgentRunsTool(extra_tools[0], command="evilbin {target}")
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_route_refused")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "not_executed"
    assert "refused" in reports[0]["detail"].lower()


def test_agent_path_all_timed_out_is_timeout(monkeypatch, tmp_path):
    # Every executed attempt was killed by its deadline (B1 'timeout'): the report must be
    # 'timeout', NOT 'done'. A timeout sets ran=True, so the netns-block check alone would
    # have left it 'done' (R10 on the agent path, Review Focus 4).
    monkeypatch.setattr("offense.executor.execute_command",
                        lambda rendered, **kw: ("timeout", "partial output"))

    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        return _AgentRunsTool(extra_tools[0])   # runs nmap -p {port} {target}
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_route_timeout")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "timeout"


class _AgentRefuseThenRead:
    """Refuses one offensive command (populates off_state.refusals), then ANOTHER tool returns text."""
    def __init__(self, off_tool, text):
        self.off_tool = off_tool
        self.text = text

    def invoke(self, payload, config=None):
        refusal = self.off_tool.invoke({"command": "evilbin {target}"})   # not allowlisted -> refused
        return {"messages": [
            type("T", (), {"type": "tool", "name": "run_offensive_command", "content": refusal})(),
            type("T", (), {"type": "tool", "name": "http_get", "content": self.text})(),
            type("A", (), {"type": "ai", "content": "summary"})()]}


def test_other_tool_output_survives_a_not_executed_downgrade(monkeypatch, tmp_path):
    # C2: a refusal downgrades the status to not_executed, but a finding another tool (http_get)
    # read AFTER the refusal must NOT be thrown away — it still reaches reconciliation. The
    # run_offensive_command refusal message itself is not useful output and stays out.
    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        return _AgentRefuseThenRead(extra_tools[0], text="Found creds admin:Pw1")
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_other_out")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "not_executed"
    assert "admin:Pw1" in reports[0]["tool_output"]       # other-tool finding preserved for reconcile
    assert "refused" not in reports[0]["tool_output"]     # the offensive refusal message is dropped


class _AgentOtherToolOnly:
    """Never calls run_offensive_command; another tool returns content -> a genuine 'done'."""
    def __init__(self, text):
        self.text = text

    def invoke(self, payload, config=None):
        return {"messages": [
            type("T", (), {"type": "tool", "name": "http_get", "content": self.text})(),
            type("A", (), {"type": "ai", "content": "summary"})()]}


def test_c2bis_detail_names_preserved_other_tool_content(monkeypatch, tmp_path):
    # C2-bis: the technique's own command did not run (refused), but another tool returned content
    # that WAS reconciled. The detail must say content was kept and reconciled (size only), not read
    # as "nothing obtained"; the status stays not_executed and the content itself never leaks there.
    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        return _AgentRefuseThenRead(extra_tools[0], text="Found creds admin:Pw1")
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_c2bis_detail")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "not_executed"
    detail = reports[0]["detail"].lower()
    assert "reconcil" in detail and "char" in detail      # content kept + reconciled, size named
    assert "admin:pw1" not in detail                      # size only, never the content itself


def test_c2bis_refusal_only_detail_has_no_preserved_content_note(monkeypatch, tmp_path):
    # C2-bis: with no other-tool content, the detail must NOT claim any content was kept.
    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        return _AgentRunsTool(extra_tools[0], command="evilbin {target}")   # refused, no other tool
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_c2bis_refonly")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "not_executed"
    assert "refused" in reports[0]["detail"].lower()
    assert "reconcil" not in reports[0]["detail"].lower()


def test_c2bis_no_offensive_call_with_other_tool_output_stays_done(monkeypatch, tmp_path):
    # C2-bis non-regression: run_offensive_command was NEVER called and another tool produced
    # output — still a genuine 'done' (the else branch), not downgraded to not_executed.
    def _build(domain, world=None, mission_context="", *, extra_tools=None, model=None):
        return _AgentOtherToolOnly(text="Listing: index.html")
    monkeypatch.setattr("agents.dynamic_agent.build_task_agent", _build)
    state, cfg = _setup(monkeypatch, tmp_path, _tech("builtin"), "t_c2bis_done")
    reports = orch.node_execute(state, cfg)["execution_reports"]
    assert reports[0]["status"] == "done"
