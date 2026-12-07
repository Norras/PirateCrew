"""Outil agentique run_offensive_command + allowlist derivee du catalogue de confiance.
Deterministe : `execute` est injecte, aucun LLM ni reseau."""
import pytest

import scope
import tools.registry as reg
import orchestrator as orch
from catalog.loader import Technique
from scope import Scope
from state.world_model import WorldModel, Credential

SECRET = "Hunter2xyz"


def _tech(tool="nmap", tid="t1", provided_by="builtin", signal="Pwn3d", opens=False):
    return Technique(id=tid, name=tid, domain="recon", service="smb", requires=set(),
                     tool=tool, command_template="", success_signal=signal,
                     provided_by=provided_by, opens_session=opens)


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    log = str(tmp_path / "audit.log")
    monkeypatch.setattr(reg, "AUDIT_LOG", log)
    monkeypatch.setattr(scope, "AUDIT_LOG", log)
    if hasattr(scope, "_SECRETS"):
        scope._SECRETS.clear()
    yield log
    if hasattr(scope, "_SECRETS"):
        scope._SECRETS.clear()


class Fake:
    def __init__(self, outs):
        self.outs = list(outs)
        self.calls = []

    def __call__(self, rendered, timeout=120, **kw):
        self.calls.append(rendered)
        return self.outs[min(len(self.calls), len(self.outs)) - 1]


def _world(with_cred=False):
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    creds = []
    if with_cred:
        c = Credential(kind="password", principal="svc", secret=SECRET)
        wm.add_credential(c)
        creds = [c]
    return wm, creds


def _mk(wm, creds, fake, tech=None, allow=None, **kw):
    return orch.make_run_offensive_command_tool(
        wm, tech or _tech(), "10.10.10.5", 445, creds, {}, allow or {"nmap"},
        execute=fake, **kw)


def _exec_ev(wm):
    return [e for e in wm.evidence if e.get("phase") == "execute"]


def test_trusted_allow_set_excludes_llm_techniques():
    cat = [_tech("nmap", "a", "builtin"), _tech("hydra", "b", "operator"),
           _tech("strace", "c", "llm"), _tech("", "d", "builtin"), _tech("  ", "e", "operator")]
    assert orch._trusted_allow_set(cat) == {"nmap", "hydra", "smbclient"}


def test_fail_fail_success_persists_each_attempt():
    wm, creds = _world()
    fake = Fake([("done", "nothing"), ("done", "still nothing"), ("done", "found Pwn3d")])
    t = _mk(wm, creds, fake)
    outs = [t.invoke({"command": "nmap -p {port} {target}"}) for _ in range(3)]
    assert "Pwn3d" in outs[2] and "attempt 3/3" in outs[2]
    ev = _exec_ev(wm)
    assert len(ev) == 3 and all("rendered" in e for e in ev)
    assert ev[0]["rendered"] == "nmap -p 445 10.10.10.5"


def test_budget_blocks_fourth_call():
    wm, creds = _world()
    fake = Fake([("done", "x")])
    t = _mk(wm, creds, fake, max_attempts=3)
    for _ in range(3):
        t.invoke({"command": "nmap {target}"})
    out = t.invoke({"command": "nmap {target}"})
    assert "No attempts left" in out
    assert len(fake.calls) == 3 and len(_exec_ev(wm)) == 3


def test_allowlist_refusal_consumes_attempt_without_executing():
    wm, creds = _world()
    fake = Fake([("done", "x")])
    t = _mk(wm, creds, fake, max_attempts=2)
    out = t.invoke({"command": "bash -c 'id'"})
    assert "refused" in out and "attempt 1/2" in out
    assert fake.calls == [] and _exec_ev(wm) == []
    t.invoke({"command": "bash -c 'id'"})
    assert "No attempts left" in t.invoke({"command": "nmap {target}"})
    assert fake.calls == []


def test_secret_never_returned_to_agent_but_kept_at_rest():
    wm, creds = _world(with_cred=True)
    fake = Fake([("done", f"login ok password={SECRET}")])
    t = _mk(wm, creds, fake, allow={"smbclient"})
    out = t.invoke({"command": "smbclient //{target}/c -U {user}%{password}"})
    assert "***" in out and SECRET not in out
    assert SECRET in _exec_ev(wm)[0]["rendered"]


def test_session_opened_unauthorized():
    wm, creds = _world()
    fake = Fake([("done", "SMB Pwn3d!")])
    t = _mk(wm, creds, fake, tech=_tech(opens=True))
    n0 = len(wm.sessions)
    t.invoke({"command": "nmap {target}"})
    assert len(wm.sessions) == n0 + 1
    assert wm.sessions[-1].authorized is False


def test_audit_log_has_tool_name_but_no_secret_nor_argv(_isolate):
    wm, creds = _world(with_cred=True)
    fake = Fake([("done", "ok")])
    t = _mk(wm, creds, fake, allow={"smbclient"}, tech=_tech(tool="smbclient"))
    t.invoke({"command": "smbclient //{target}/archives -U {user}%{password}"})
    with open(_isolate, encoding="utf-8") as fh:
        audit = fh.read()
    assert "EXEC_TOOL" in audit and "smbclient" in audit
    assert SECRET not in audit and "archives" not in audit and "-U" not in audit


@pytest.mark.parametrize("val,expected", [("abc", 3), ("5", 5), ("0", 1), ("-4", 1), ("", 3)])
def test_tech_attempts_env_parsing(monkeypatch, val, expected):
    monkeypatch.setenv("PIRATECREW_TECH_ATTEMPTS", val)
    assert orch._tech_attempts() == expected


def test_tech_attempts_default(monkeypatch):
    monkeypatch.delenv("PIRATECREW_TECH_ATTEMPTS", raising=False)
    assert orch._tech_attempts() == 3


def test_rejects_format_field_tricks_no_secret_fragment():
    # str.format tricks ({x[0]}, {x:.4}, {x!r}, {x.y}, {}, {0}) would let the agent emit
    # a FRAGMENT of a secret past _redact (whole-secret / high-entropy only): refuse them
    # before rendering, without executing.
    wm, creds = _world(with_cred=True)
    fake = Fake([("done", "x")])
    t = _mk(wm, creds, fake, allow={"nmap"}, max_attempts=10)
    for bad in ("nmap {password[0]}", "nmap {password:.4}", "nmap {password!r}",
                "nmap {hash.__class__}", "nmap {target[0]}", "nmap {}", "nmap {0}"):
        out = t.invoke({"command": bad})
        assert "refused" in out, bad
        assert SECRET not in out and SECRET.lower() not in out and SECRET[:4] not in out, bad
    assert fake.calls == [] and _exec_ev(wm) == []


def test_refusal_never_echoes_secret_placed_as_binary():
    # Secret as argv0 ({password}/{hash} in command position) -> binary_allowed's reason
    # embeds the (lowercased) secret; the refusal must be redacted before it reaches the agent.
    wm, creds = _world(with_cred=True)
    fake = Fake([("done", "x")])
    t = _mk(wm, creds, fake, allow={"nmap"}, max_attempts=4)
    for cmd in ("{password} -x", "{hash}"):
        out = t.invoke({"command": cmd})
        assert "refused" in out, cmd
        assert SECRET not in out and SECRET.lower() not in out, cmd
    assert fake.calls == []


def test_unfillable_placeholder_refused_without_executing():
    # No cred available: {password} is unfillable. The tool refuses (fail-visible, budget
    # consumed) and names the placeholder, instead of running the raw template.
    wm, creds = _world()                       # no credential
    fake = Fake([("done", "x")])
    t = _mk(wm, creds, fake, allow={"nmap"}, max_attempts=3)
    out = t.invoke({"command": "nmap -U {password} {target}"})
    assert "refused" in out and "{password}" in out
    assert fake.calls == [] and _exec_ev(wm) == []
