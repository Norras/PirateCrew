"""Integration proof of the network scope — it is the KERNEL that is tested.

These tests call `netns.run_isolated` directly, WITHOUT going through
`offense.guardrails`: they prove the boundary holds even when the text check
lets everything through, and however the host is written.

Test bench: a second namespace (`pc-it-target`) plays the target, with one
in-scope address (198.51.100.10) and one out-of-scope address (203.0.113.9),
both served by the same HTTP server. Nothing leaves the machine.

Run (Linux, root):
    sudo PIRATECREW_NETNS_IT=1 venv/bin/pytest tests/test_netns_integration.py -v
"""
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

try:
    import pwd
except ImportError:          # Windows: module absent, the tests are skipped there
    pwd = None

import pytest

from offense import netns
from scope import Scope, set_active_scope

from netns_bench import CURL, IN_SCOPE, MARKER, MARKS, OUT_OF_SCOPE
from netns_bench import _active_scope, bench  # noqa: F401 — test bench fixtures
from netns_bench import sh as _sh

pytestmark = MARKS


def test_in_scope_reachable():
    assert MARKER in netns.run_isolated([*CURL, f"http://{IN_SCOPE}:8000/"])


@pytest.mark.parametrize("url", [
    "http://198.51.100.10.:8000/",     # trailing dot
    "http://3325256714:8000/",         # decimal
    "http://0xc633640a:8000/",         # hexadecimal
    "http:///198.51.100.10:8000/",     # slash confusion
])
def test_in_scope_reachable_whatever_the_notation(url):
    # Control for the notations: curl does accept them and connects. The
    # symmetric test below is therefore not green "because curl rejects the URL".
    assert MARKER in netns.run_isolated([*CURL, url])


@pytest.mark.parametrize("url", [
    "http://203.0.113.9:8000/",        # classic dotted
    "http://203.0.113.9.:8000/",       # trailing dot
    "http://3405803785:8000/",         # decimal
    "http://0xcb007109:8000/",         # hexadecimal
    "http:///203.0.113.9:8000/",       # slash confusion
])
def test_out_of_scope_blocked_whatever_the_notation(url):
    assert MARKER not in netns.run_isolated([*CURL, url])


@pytest.mark.parametrize("url", [
    f"http://{netns.HOST_ADDR}:8001/",  # the host, via the namespace link
    "http://127.0.0.1:8001/",          # loopback: the namespace's own, empty
    "http://198.51.100.1:8001/",       # another host address
])
def test_host_services_unreachable(url):
    assert MARKER not in netns.run_isolated([*CURL, url])


def test_no_dns():
    # "(no output)" is the empty-output marker produced by tools.registry._run
    assert netns.run_isolated(["getent", "hosts", "example.com"]) == "(no output)"


def test_privileges_follow_the_caller():
    expected = os.environ.get("SUDO_UID", "0")
    assert netns.run_isolated(["id", "-u"]).strip() == expected


def test_no_ipv6_in_namespace():
    assert "inet6" not in netns.run_isolated(["ip", "-6", "addr", "show"])


def test_scope_drift_blocks():
    set_active_scope(Scope.from_lines([f"{IN_SCOPE}/32", f"{OUT_OF_SCOPE}/32"]))
    with pytest.raises(netns.NetnsError, match="offense.netns up"):
        netns.run_isolated([*CURL, f"http://{OUT_OF_SCOPE}:8000/"])


def test_widening_scope_opens_exactly_that_address(bench):
    # Re-running `up` with a widened scope (namespace already in place) opens
    # the added address; going back to the initial scope closes it again. So it is
    # indeed the set — and only the set — that decides.
    wide = Scope.from_lines([f"{IN_SCOPE}/32", f"{OUT_OF_SCOPE}/32"])
    try:
        netns.up(wide)
        set_active_scope(wide)
        assert MARKER in netns.run_isolated([*CURL, f"http://{OUT_OF_SCOPE}:8000/"])
    finally:
        netns.up(bench)
        set_active_scope(bench)
    assert MARKER not in netns.run_isolated([*CURL, f"http://{OUT_OF_SCOPE}:8000/"])
    assert MARKER in netns.run_isolated([*CURL, f"http://{IN_SCOPE}:8000/"])


def test_timeout_is_enforced_inside_the_namespace():
    # The deadline is applied after privileges are dropped (`timeout`), not only by subprocess on
    # the caller's side: the command is really killed, and run_isolated now surfaces that as
    # CommandTimeout (C1/C4) — not a tool result, not a NetnsError.
    start = time.monotonic()
    with pytest.raises(netns.CommandTimeout):
        netns.run_isolated(["sleep", "300"], timeout=2)
    assert time.monotonic() - start < 12
    assert _sh("ip", "netns", "pids", netns.NS_NAME).stdout.strip() == ""


@pytest.fixture
def tool_dir():
    # "User" tool directory (like venv/bin, ~/.local/bin), readable
    # after privileges are dropped.
    path = tempfile.mkdtemp(prefix="pc-it-bin-", dir="/tmp")
    os.chmod(path, 0o755)
    tool = os.path.join(path, "pc-it-tool")
    with open(tool, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\necho TOOL_OK\n")
    os.chmod(tool, 0o755)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_tool_on_callers_path_is_found(tool_dir, monkeypatch):
    # The helper script fixes its own PATH; the mission's PATH is handed back to
    # the tool after privileges are dropped.
    monkeypatch.setenv("PATH", f"{tool_dir}:{os.environ['PATH']}")
    assert "TOOL_OK" in netns.run_isolated(["pc-it-tool"])


def test_tool_on_callers_path_is_found_through_sudo(tool_dir, monkeypatch):
    # Same thing going through sudo for real (environment reset,
    # secure_path). Run by root, sudo does not ask for a password.
    monkeypatch.setattr(netns, "_is_root", lambda: False)
    monkeypatch.setenv("PATH", f"{tool_dir}:{os.environ['PATH']}")
    assert "TOOL_OK" in netns.run_isolated(["pc-it-tool"])
    assert MARKER in netns.run_isolated([*CURL, f"http://{IN_SCOPE}:8000/"])
    assert MARKER not in netns.run_isolated([*CURL, f"http://{OUT_OF_SCOPE}:8000/"])


def test_identity_environment_follows_the_caller():
    name = pwd.getpwuid(int(os.environ.get("SUDO_UID", "0"))).pw_name
    assert netns.run_isolated(["printenv", "USER"]).strip() == name
    assert netns.run_isolated(["printenv", "LOGNAME"]).strip() == name
    assert netns.run_isolated(["printenv", "HOME"]).strip() == pwd.getpwnam(name).pw_dir


_WIN_CMD = "/mnt/c/Windows/System32/cmd.exe"


@pytest.mark.skipif(not os.path.exists(_WIN_CMD), reason="Windows interop: WSL only")
def test_wsl_interop_is_closed_inside_the_namespace():
    # Under WSL2, a Windows binary launched from Linux runs on the Windows side,
    # outside any network namespace: `curl.exe` would get out without going through the
    # filter. Interop must therefore be inoperative for isolated commands.
    # With interop masked, GNU `timeout` cannot exec the Windows PE: it reports 126/127, which
    # run_isolated now surfaces as CommandNotRunnable (C6). Either outcome — that exception, or a
    # returned string without INTEROP_OK — proves interop stayed closed.
    try:
        out = netns.run_isolated([_WIN_CMD, "/c", "echo", "INTEROP_OK"])
    except netns.CommandNotRunnable:
        return
    assert "INTEROP_OK" not in out


def test_down_cuts_a_running_command_and_up_works_again(bench):
    # A command still occupies the namespace: `ip netns del` does not destroy it.
    # The teardown must still cut its link (no more transit possible once the
    # table is removed), and a following `up` must succeed.
    pinned = subprocess.Popen(["ip", "netns", "exec", netns.NS_NAME, "sleep", "60"])
    try:
        time.sleep(0.5)
        netns.down()
        assert _sh("ip", "link", "show", netns.HOST_IF, check=False).returncode != 0
        netns.up(bench)
        assert MARKER in netns.run_isolated([*CURL, f"http://{IN_SCOPE}:8000/"])
    finally:
        pinned.kill()
        pinned.wait(timeout=5)
        netns.up(bench)


def test_rules_flushed_blocks(bench):
    # `nft flush table` keeps the set (so the set verification would pass) but
    # empties the chains: no filter at all. The helper script must refuse.
    _sh("nft", "flush", "table", "inet", "piratecrew")
    try:
        with pytest.raises(netns.NetnsError):
            netns.run_isolated([*CURL, f"http://{IN_SCOPE}:8000/"])
    finally:
        netns.up(bench)


def test_namespace_removed_blocks(bench):
    # Table present but namespace gone: explicit block, not a
    # "tool output" that would mark the technique as tried.
    _sh("ip", "netns", "del", netns.NS_NAME)
    try:
        with pytest.raises(netns.NetnsError, match="namespace pc-offense missing"):
            netns.run_isolated([*CURL, f"http://{IN_SCOPE}:8000/"])
    finally:
        netns.up(bench)


# =========================================================================== #
# D1 (Task 8): read-only repository + per-mission writable work dir.
#
# Proved through the FULL helper (ro bind-remount of the repo + private PID
# namespace with --mount-proc): the 7 exit codes (R1), repo writes refused
# (relative / absolute / via another process's /proc) while reads stay possible,
# a helper refusal surfacing as NetnsError (P2/P7), the work dir writable but
# noexec and visible to the orchestrator afterwards, adversarial --workdir ids
# refused (incl. the realpath/symlink attack the validator exists for),
# background processes reaped, the allowlist still writable host-side during a
# command, and R2 positive. Real dirs under <repo>/missions/ are swept (P7).
#
# NOTE (gated run, R1 "prove before freezing"): these pass on ext4 (/home). On
# /mnt/c (drvfs) remount flags (ro, noexec) may not be honoured — if so, D1 does
# NOT protect a /mnt/c checkout and missions must run from an ext4 path. Each of
# these mutations must turn at least one test below RED, else it proves nothing:
# drop the ro remount -> repo-write tests; drop --mount-proc -> the /proc test;
# drop noexec -> the noexec test; drop the PID ns / --kill-child -> the reap
# test; drop `2>/dev/null` on the brace group -> a refusal loses its prefix.
# =========================================================================== #
_SUDO_UID = int(os.environ.get("SUDO_UID", "0"))
_REPO = Path(os.path.realpath(os.getcwd()))   # == the helper's PROT (pwd -P): the launch dir


def _repo_is_case_insensitive():
    """True iff `_REPO` sits on a case-insensitive fs (drvfs/9p under /mnt/c): the uppercased name
    resolves to the SAME directory. F1's whole-mount remount only triggers there."""
    alias = _REPO.parent / _REPO.name.upper()
    try:
        return _REPO.name.upper() != _REPO.name and alias.exists() and os.path.samefile(alias, _REPO)
    except OSError:
        return False


@pytest.fixture(scope="module", autouse=True)
def _sweep_it_missions():
    # P7 + Step 4 (identical Kali before/after): remove every mission dir the tests create. If
    # the tests had to create missions/ itself (root-owned, since the bench runs as root), remove
    # it too — otherwise the orchestrator (uid 1000) could no longer create missions there.
    missions = _REPO / "missions"
    created_missions = not missions.exists()
    yield
    if missions.is_dir():
        for p in missions.glob("pc-it-*"):
            shutil.rmtree(p, ignore_errors=True)
        if created_missions:
            try:
                missions.rmdir()
            except OSError:
                pass


@pytest.fixture(autouse=True)
def _clear_workdir_after():
    # No armed work dir leaks into the next test: the default is a fully read-only repo.
    yield
    netns.set_mission_workdir(None)


@pytest.fixture
def repo_clean():
    yield
    for p in _REPO.glob("pc_it_*witness"):
        p.unlink(missing_ok=True)


@pytest.fixture
def mission_workdir():
    """A real <repo>/missions/<id>/work owned by the mission user (SUDO_UID), armed as the bare
    id. The helper rebuilds and mounts it rw,noexec. Removed afterwards (P7)."""
    mid = f"pc-it-{os.getpid()}"
    base = _REPO / "missions" / mid
    work = base / "work"
    work.mkdir(parents=True, exist_ok=True)
    os.chown(base, _SUDO_UID, -1)
    os.chown(work, _SUDO_UID, -1)
    netns.set_mission_workdir(mid)
    try:
        yield mid, work
    finally:
        netns.set_mission_workdir(None)
        shutil.rmtree(base, ignore_errors=True)


# --- the 7 exit codes of § 11.1, through the full helper (R1) -------------- #
def test_d1_exit3_returns_output():
    netns.set_mission_workdir(None)
    assert "X3" in netns.run_isolated(["sh", "-c", "echo X3; exit 3"])


def test_d1_exit127_not_runnable():
    netns.set_mission_workdir(None)
    with pytest.raises(netns.CommandNotRunnable):
        netns.run_isolated([f"pc-it-absent-{os.getpid()}"])


def test_d1_exit126_not_runnable():
    netns.set_mission_workdir(None)
    f = f"/tmp/pc_it_notexec_{os.getpid()}"       # /tmp: reachable by the mission uid, unlike tmp_path
    with open(f, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\necho no\n")
    os.chmod(f, 0o644)                            # readable, NOT executable -> 126
    try:
        with pytest.raises(netns.CommandNotRunnable):
            netns.run_isolated([f])
    finally:
        os.unlink(f)


def test_d1_deadline124_is_timeout():
    netns.set_mission_workdir(None)
    with pytest.raises(netns.CommandTimeout):
        netns.run_isolated(["sleep", "300"], timeout=2)


def test_d1_deadline137_is_timeout():
    # TERM ignored -> `timeout -k 5` escalates to KILL at the deadline -> CommandTimeout (C9).
    netns.set_mission_workdir(None)
    with pytest.raises(netns.CommandTimeout):
        netns.run_isolated(["sh", "-c", "trap '' TERM; sleep 300"], timeout=2)


def test_d1_early137_is_bare_command_failed():
    # A signal kills the tool BEFORE the deadline: an honest failure, not a timeout, not 'done'.
    netns.set_mission_workdir(None)
    with pytest.raises(netns.CommandFailed) as ei:
        netns.run_isolated(["sh", "-c", "kill -9 $$"], timeout=30)
    assert not isinstance(ei.value, (netns.CommandTimeout, netns.CommandNotRunnable))


def test_d1_early124_returns_output():
    # The tool's OWN exit 124, well before the deadline: returned with its output, not a timeout.
    netns.set_mission_workdir(None)
    assert "E124" in netns.run_isolated(["sh", "-c", "echo E124; exit 124"], timeout=30)


# --- repository read-only inside the namespace (cause pinned: EROFS) -------- #
def test_d1_repo_write_refused_relative(repo_clean):
    netns.set_mission_workdir(None)
    out = netns.run_isolated(["sh", "-c", "echo x > pc_it_rel_witness"])
    assert "Read-only file system" in out       # EROFS, not EACCES: the command really ran
    assert not (_REPO / "pc_it_rel_witness").exists()


def test_d1_repo_write_refused_absolute(repo_clean):
    netns.set_mission_workdir(None)
    target = _REPO / "pc_it_abs_witness"
    out = netns.run_isolated(["sh", "-c", f"echo x > {shlex.quote(str(target))}"])
    assert "Read-only file system" in out
    assert not target.exists()


def test_d1_repo_write_refused_via_external_proc(repo_clean):
    # The /proc escape piste 1 (ro mount) leaves open: an external SAME-UID process (like the
    # orchestrator during a mission), cwd = repo root (writable on the host), reachable via
    # /proc/<pid>/cwd. The private PID ns + remounted /proc hide that pid -> the path vanishes.
    netns.set_mission_workdir(None)
    witness = subprocess.Popen(
        ["setpriv", "--reuid", str(_SUDO_UID), "--regid", str(_SUDO_UID), "--clear-groups",
         "sleep", "60"],
        cwd=str(_REPO))
    try:
        assert os.path.exists(f"/proc/{witness.pid}")   # control: the witness IS alive on the host
        out = netns.run_isolated(
            ["sh", "-c", f"echo x > /proc/{witness.pid}/cwd/pc_it_proc_witness"])
        assert not (_REPO / "pc_it_proc_witness").exists()   # escape closed: file never created
        # Cause: that live host pid is simply absent from the namespace's private /proc
        # (--mount-proc), so the path cannot resolve (dash: "Directory nonexistent").
        assert "nonexistent" in out or "No such file" in out
    finally:
        witness.kill()
        witness.wait(timeout=5)


def test_d1_repo_is_readable():
    netns.set_mission_workdir(None)
    assert "PirateCrew" in netns.run_isolated(["cat", "README.md"])


# --- a helper refusal surfaces as NetnsError, never as tool output (P2/P7) -- #
@pytest.mark.parametrize("bad_id", ["", "a/b", "..", ".", "x;y", "has space", "/abs"])
def test_d1_adversarial_workdir_id_refused(bad_id):
    netns.set_mission_workdir(bad_id)
    with pytest.raises(netns.NetnsError):
        netns.run_isolated(["id"])


def test_d1_nonexistent_workdir_refused():
    netns.set_mission_workdir(f"pc-it-ghost-{os.getpid()}")
    with pytest.raises(netns.NetnsError):
        netns.run_isolated(["id"])


def test_d1_workdir_symlink_to_repo_refused(repo_clean):
    # THE attack the realpath check exists for: work is a symlink to the repo root. `mount --bind`
    # follows symlinks, so without the canonicity check this would remount the whole repo rw.
    mid = f"pc-it-symlink-{os.getpid()}"
    base = _REPO / "missions" / mid
    base.mkdir(parents=True, exist_ok=True)
    os.chown(base, _SUDO_UID, -1)
    os.symlink(str(_REPO), str(base / "work"))
    os.chown(base / "work", _SUDO_UID, -1, follow_symlinks=False)
    netns.set_mission_workdir(mid)
    try:
        with pytest.raises(netns.NetnsError):
            netns.run_isolated(["id"])
        netns.set_mission_workdir(None)         # and the repo is still read-only afterwards
        out = netns.run_isolated(["sh", "-c", "echo x > pc_it_after_symlink_witness"])
        assert "Read-only file system" in out
        assert not (_REPO / "pc_it_after_symlink_witness").exists()
    finally:
        netns.set_mission_workdir(None)
        shutil.rmtree(base, ignore_errors=True)


@pytest.mark.skipif(_SUDO_UID == 0, reason="needs a mission uid != root")
def test_d1_workdir_owned_by_root_refused():
    mid = f"pc-it-rootowned-{os.getpid()}"
    base = _REPO / "missions" / mid
    work = base / "work"
    work.mkdir(parents=True, exist_ok=True)      # owned by root (the bench runs as root)
    try:
        if os.stat(work).st_uid == _SUDO_UID:
            pytest.skip("filesystem fakes ownership (drvfs): wrong-owner refusal untestable here")
        netns.set_mission_workdir(mid)
        with pytest.raises(netns.NetnsError):
            netns.run_isolated(["id"])
    finally:
        netns.set_mission_workdir(None)
        shutil.rmtree(base, ignore_errors=True)


# --- per-mission work dir: writable, result visible, noexec ---------------- #
def test_d1_workdir_writable_and_result_visible(mission_workdir):
    mid, work = mission_workdir
    assert "RESULT" in netns.run_isolated(["sh", "-c", "echo RESULT > out.txt && cat out.txt"])
    produced = work / "out.txt"
    assert produced.is_file() and produced.read_text().strip() == "RESULT"


def test_d1_workdir_is_noexec(mission_workdir):
    mid, work = mission_workdir
    netns.run_isolated(["sh", "-c", "printf '#!/bin/sh\\necho RAN\\n' > t.sh && chmod +x t.sh"])
    out = netns.run_isolated(["sh", "-c", "./t.sh 2>/dev/null; echo DONE"])
    assert "RAN" not in out and "DONE" in out


def test_d1_workdir_parent_is_read_only(mission_workdir):
    # F5: only `work` is writable; its parent `missions/<id>/` stays under the repo's ro bind.
    mid, work = mission_workdir
    out = netns.run_isolated(["sh", "-c", "echo x > ../pc_it_parent_witness"])
    assert "Read-only file system" in out
    assert not (work.parent / "pc_it_parent_witness").exists()


def test_d1_tmp_is_writable():
    # F5: /tmp is NOT part of the read-only repo bind; a tool may use it for scratch.
    netns.set_mission_workdir(None)
    out = netns.run_isolated(
        ["sh", "-c", "echo ok > /tmp/pc_it_tmp_$$ && cat /tmp/pc_it_tmp_$$ && rm -f /tmp/pc_it_tmp_$$"])
    assert "ok" in out


def test_d1_repo_case_alias_write_refused(repo_clean):
    # F1 (§13.3): on a case-insensitive fs the per-path ro bind misses a case-alias of the repo dir
    # (drvfs sees two VFS names for one Windows dir). The whole-mount ro remount must refuse the
    # alias too. Skipped on a case-sensitive fs, where no such alias exists.
    if not _repo_is_case_insensitive():
        pytest.skip("repo is not on a case-insensitive filesystem (no case-alias to exploit)")
    alias = _REPO.parent / _REPO.name.upper()
    out = netns.run_isolated(["sh", "-c", f'echo x > "{alias}/pc_it_alias_witness"'])
    assert "Read-only file system" in out
    assert not (_REPO / "pc_it_alias_witness").exists()


def test_d1_host_filesystem_stays_writable(repo_clean):
    # F1 safety (advisor): the whole-mount remount is `remount,ro,BIND`, scoped to the mission's
    # private mount ns. A bind-LESS remount would set the superblock read-only and freeze the HOST's
    # view of the fs too — persistently, since a superblock change outlives the namespace. Prove the
    # host can still write the fs after a command triggered F1's remount.
    if not _repo_is_case_insensitive():
        pytest.skip("F1 whole-mount remount only triggers on a case-insensitive filesystem")
    netns.run_isolated(["true"])                       # triggers the remount inside the mission ns
    probe = _REPO / "pc_it_host_witness"
    probe.write_text("host-can-write")                 # the host, outside the ns, must still write
    assert probe.read_text() == "host-can-write"


# --- other measures (§ 6, § 11) -------------------------------------------- #
def test_d1_background_process_is_reaped():
    # The private PID namespace (--kill-child) reaps a backgrounded child when the command returns.
    netns.set_mission_workdir(None)
    netns.run_isolated(["sh", "-c", "sleep 300 & echo STARTED"], timeout=10)
    assert _sh("ip", "netns", "pids", netns.NS_NAME).stdout.strip() == ""


def test_d1_check_path_still_reads_the_set():
    # --check runs at the OUTER helper level (before ip netns exec): no mount, still returns the set.
    netns.set_mission_workdir(None)
    assert any(IN_SCOPE in str(n) for n in netns.installed_networks())


def test_d1_allowlist_writable_host_side_during_a_command(repo_clean):
    # D1 makes the repo read-only INSIDE the private mount ns only; the operator, host-side (like
    # the orchestrator), can still authorise a tool WHILE a mission command runs.
    import threading
    from offense.tool_allowlist import add_allowed_tool
    netns.set_mission_workdir(None)
    runner = threading.Thread(target=lambda: netns.run_isolated(["sleep", "3"], timeout=15))
    runner.start()
    try:
        time.sleep(0.5)                          # the command is running inside the namespace
        witness = _REPO / "pc_it_allow_witness"
        add_allowed_tool("nmap", path=str(witness))
        assert witness.is_file() and "nmap" in witness.read_text()
    finally:
        runner.join(timeout=20)


def test_d1_assert_helper_current_passes_on_installed_helper():
    netns.assert_helper_current()                # R2 positive: after `up`, the real file matches


def test_table_removed_blocks():   # last: destroys the table
    _sh("nft", "delete", "table", "inet", "piratecrew")
    with pytest.raises(netns.NetnsError):
        netns.run_isolated([*CURL, f"http://{IN_SCOPE}:8000/"])
    # The helper script itself refuses to enter an unfiltered namespace.
    assert _sh(netns.HELPER_PATH, "true", check=False).returncode == 97
