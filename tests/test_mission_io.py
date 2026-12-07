import json
from pathlib import Path
from scope import Scope
from state.world_model import WorldModel, Credential, Session
from state import mission_io


def test_new_mission_id_sanitises_target():
    mid = mission_io.new_mission_id("127.0.0.1")
    assert mid.startswith("127.0.0.1-") and ":" not in mid and "/" not in mid
    assert ":" not in mission_io.new_mission_id("fe80::1")  # IPv6 sanitized


def test_save_world_writes_json(tmp_path):
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    wm.add_credential(Credential(kind="password", principal="admin", secret="pw123"))
    p = mission_io.save_world(wm, "m1", root=tmp_path)
    assert p == tmp_path / "m1" / "world.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    assert data["credentials"][0]["secret"] == "pw123"


def test_work_dir_is_under_mission_dir(tmp_path):
    # D1: the per-mission writable scratch dir lives inside the mission dir, under `missions/`
    # (already gitignored). The orchestrator creates it 0700 and passes it to the helper.
    assert mission_io.work_dir("scope-20261207-120000", root=tmp_path) == \
        tmp_path / "scope-20261207-120000" / "work"


def test_gitignore_excludes_missions():
    gi = (Path(__file__).resolve().parent.parent / ".gitignore").read_text(encoding="utf-8")
    assert "missions/" in gi


def test_render_report_lists_findings():
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    wm.add_service("10.10.10.5", 445, name="smb")
    wm.add_credential(Credential(kind="password", principal="admin", secret="pw123"))
    wm.add_session(Session(host="10.10.10.5", channel="evil-winrm"))  # authorized=False
    md = mission_io.render_report(wm)
    for token in ("10.10.10.5", "445", "smb", "admin", "pw123"):
        assert token in md
    assert "pending" in md.lower()  # unauthorized session


def test_report_lists_notes_and_vectors():
    # N3/R11: the report has a Findings section — operator notes and attack vectors. The report
    # is the operator artifact (credentials in clear), so path/param are admitted here.
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    wm.add_service("10.10.10.5", 80, name="http")
    wm.add_evidence({"kind": "note", "host": "10.10.10.5", "detail": "admin panel at /manage"})
    wm.add_vector("10.10.10.5", 80, "http", "sqli", "login.php?u=1", param="user")
    md = mission_io.render_report(wm)
    assert "admin panel at /manage" in md             # note
    assert "sqli" in md and "login.php" in md         # vector (path admitted in the report)


def test_report_omits_installed_tool_from_missing(monkeypatch):
    # N3/R11: a tool now present on PATH is no longer listed under Missing tools; a still-absent
    # one stays.
    import shutil
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    wm.add_evidence({"kind": "tool_request", "tool": "nmap", "technique": "t1", "host": "10.10.10.5"})
    wm.add_evidence({"kind": "tool_request", "tool": "ssh-user-enum", "technique": "t2",
                     "host": "10.10.10.5"})
    monkeypatch.setattr(shutil, "which", lambda b: "/usr/bin/nmap" if b == "nmap" else None)
    md = mission_io.render_report(wm)
    assert "## Missing tools" in md and "ssh-user-enum" in md
    missing = md.split("## Missing tools", 1)[1]
    assert "nmap" not in missing                      # present now -> excluded


def test_save_report_writes_markdown(tmp_path):
    wm = WorldModel(scope=Scope.from_lines(["10.10.10.0/24"]))
    p = mission_io.save_report(wm, "m1", root=tmp_path)
    assert p == tmp_path / "m1" / "report.md"
    assert p.read_text(encoding="utf-8") == mission_io.render_report(wm)
