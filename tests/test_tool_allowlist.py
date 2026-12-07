"""offense.tool_allowlist — persistent operator-approved binary allowlist (A1).
Deterministic: a temp file only, no network, no real catalog."""
import offense.tool_allowlist as ta
import orchestrator as orch
from catalog.loader import Technique
from scope import Scope
from state.world_model import WorldModel


def _p(tmp_path):
    return str(tmp_path / "allowed-tools.txt")


def _tech(tool, pb="builtin", tid="a"):
    return Technique(id=tid, name=tid, domain="d", service="smb", requires=set(),
                     tool=tool, command_template="", success_signal="x", provided_by=pb)


def test_load_empty_when_absent(tmp_path):
    assert ta.load_allowed_tools(_p(tmp_path)) == set()


def test_add_then_load_roundtrip(tmp_path):
    p = _p(tmp_path)
    ta.add_allowed_tool("gobuster", p)
    ta.add_allowed_tool("gobuster", p)          # dedup: not written twice
    ta.add_allowed_tool("feroxbuster", p)
    assert ta.load_allowed_tools(p) == {"gobuster", "feroxbuster"}
    with open(p, encoding="utf-8") as fh:
        body = fh.read()
    assert "\r" not in body and body.count("gobuster") == 1   # atomic LF, deduplicated


def test_load_drops_denylisted_and_malformed(tmp_path):
    # A hand-edited file can NEVER widen the barrier: deny-listed interpreters and malformed
    # tokens are ignored on load (deny list always wins — Review Focus 2).
    p = _p(tmp_path)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("# operator allowlist\nnmap\nbash\n  python3 \nrm -rf\n\nferoxbuster\n")
    assert ta.load_allowed_tools(p) == {"nmap", "feroxbuster"}


def test_add_refuses_denylisted(tmp_path):
    p = _p(tmp_path)
    ta.add_allowed_tool("bash", p)              # interpreter: never authorised via the file
    ta.add_allowed_tool("rm -rf", p)            # malformed token
    assert ta.load_allowed_tools(p) == set()


def test_load_utf16_file_is_empty_not_a_crash(tmp_path):
    # C3: a hand-edited allowlist that is not valid UTF-8 (PowerShell 5.1 `>>` writes UTF-16) must
    # NOT crash the mission — load_allowed_tools never raises; it reads as the empty set.
    p = _p(tmp_path)
    with open(p, "wb") as fh:
        fh.write("nmap\n".encode("utf-16"))             # UTF-16 with BOM, like PowerShell `>>`
    assert ta.load_allowed_tools(p) == set()


def test_load_utf8_bom_file_loads_first_entry(tmp_path):
    # C3: a UTF-8 file with a BOM (common on Windows) must not lose its first line to the BOM.
    p = _p(tmp_path)
    with open(p, "wb") as fh:
        fh.write("﻿nmap\nferoxbuster\n".encode("utf-8"))   # UTF-8 with BOM
    assert ta.load_allowed_tools(p) == {"nmap", "feroxbuster"}


def test_add_on_undecodable_file_does_not_raise_or_clobber(tmp_path):
    # C3: add_allowed_tool must not raise on a non-UTF-8 file, and must NOT overwrite the operator's
    # file with a single token — it leaves the bytes untouched (the per-mission tool_allowed evidence
    # still admits the tool for this run).
    p = _p(tmp_path)
    raw = "nmap\n".encode("utf-16")
    with open(p, "wb") as fh:
        fh.write(raw)
    ta.add_allowed_tool("gobuster", p)                  # must not raise
    with open(p, "rb") as fh:
        assert fh.read() == raw                         # file left unchanged (not clobbered)


def test_trusted_allow_set_unions_file_and_world(tmp_path, monkeypatch):
    monkeypatch.setattr(ta, "ALLOWED_TOOLS_PATH", _p(tmp_path))
    ta.add_allowed_tool("gobuster")             # -> the redirected file (ALLOWED_TOOLS_PATH)
    wm = WorldModel(scope=Scope.from_lines(["10.0.0.0/24"]))
    wm.add_evidence({"kind": "tool_allowed", "tool": "ffuf", "via": "prompt"})  # gate-authorised (A3)
    allow = orch._trusted_allow_set([_tech("nmap")], world=wm)
    assert {"nmap", "smbclient", "gobuster", "ffuf"} <= allow
