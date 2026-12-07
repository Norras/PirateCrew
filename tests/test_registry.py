"""General registry helper tests (not scope-specific — scope lives in test_registry_scope.py)."""
import subprocess

import tools.registry as reg


def test_run_closes_stdin(monkeypatch):
    # C1: _run_rc closes stdin (subprocess.DEVNULL). A tool that reads stdin — ffuf and nikto can
    # prompt — must not block on input and hang the mission until the timeout kills the command.
    seen = {}

    class _Proc:
        returncode = 0
        stdout = "ok"
        stderr = ""

    def fake_run(cmd, **kw):
        seen.update(kw)
        return _Proc()

    monkeypatch.setattr("tools.registry.subprocess.run", fake_run)
    reg._run_rc(["nmap", "-p445", "127.0.0.1"])
    assert seen.get("stdin") is subprocess.DEVNULL
