"""Network scope (offense.netns) — unit tests.

None of these tests runs `ip`, `nft` or `sudo`: pure functions, or injected
`run` / `write`. The kernel-level proof is in test_netns_integration.py.
"""
import ipaddress
import os
import shutil
import subprocess

import pytest

from scope import Scope
from offense import netns


# --------------------------------------------------------------------------- #
# Task 1: pure generation
# --------------------------------------------------------------------------- #
def test_scope_v4_collapses_and_drops_v6():
    s = Scope.from_lines(["10.0.0.0/25", "10.0.0.128/25", "10.10.10.5", "fd00::/8"])
    assert [str(n) for n in netns.scope_v4(s)] == ["10.0.0.0/24", "10.10.10.5/32"]


def test_ruleset_is_atomic_and_scoped():
    r = netns.nft_ruleset([ipaddress.ip_network("10.0.0.0/24"), ipaddress.ip_network("10.10.10.5/32")])
    assert r.startswith("table inet piratecrew {}\ndelete table inet piratecrew\n")
    assert "elements = { 10.0.0.0/24, 10.10.10.5 }" in r
    assert 'iifname "pc-host" ip daddr @scope4 accept' in r
    assert 'iifname "pc-host" counter drop' in r
    assert r.index("@scope4 accept") < r.index('iifname "pc-host" counter drop')
    assert "hook input" in r and "hook forward" in r and "masquerade" in r


def test_ruleset_refuses_empty_and_overlap():
    with pytest.raises(netns.NetnsError):
        netns.nft_ruleset([])
    with pytest.raises(netns.NetnsError):
        netns.nft_ruleset([ipaddress.ip_network("100.127.0.0/16")])   # overlaps LINK_NET


@pytest.mark.parametrize("private", ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
def test_link_stays_out_of_private_ranges(private):
    # The internal link lives in the carrier-grade shared range (100.64.0.0/10,
    # RFC 6598), not in a private range: a test scope covering all of
    # 10/8 (or a lab in 10.200.x.x) must remain acceptable.
    link = ipaddress.ip_network(netns.LINK_NET)
    assert link.subnet_of(ipaddress.ip_network("100.64.0.0/10"))
    assert not link.overlaps(ipaddress.ip_network(private))
    assert "@scope4 accept" in netns.nft_ruleset([ipaddress.ip_network(private)])
    assert ipaddress.ip_address(netns.HOST_ADDR) in link and ipaddress.ip_address(netns.NS_ADDR) in link


def test_loopback_entries_are_reported():
    # A 127.x scope entry is unreachable from the namespace (it has its own
    # loopback): we can single it out to warn the operator.
    s = Scope.from_lines(["127.0.0.1", "10.0.0.0/24", "127.8.0.0/16"])
    assert netns.loopback_entries(s) == ["127.0.0.1/32", "127.8.0.0/16"]
    assert "127.0.0.1/32" in netns.loopback_warning(s) and "loopback" in netns.loopback_warning(s)
    other = Scope.from_lines(["10.0.0.0/24"])
    assert netns.loopback_entries(other) == [] and netns.loopback_warning(other) is None


def test_setup_orders_and_disables_v6():
    cmds = netns.setup_commands()
    assert cmds[0] == ["ip", "netns", "add", "pc-offense"]
    assert ["ip", "netns", "exec", "pc-offense", "sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1"] in cmds
    assert ["ip", "netns", "exec", "pc-offense", "ip", "route", "add", "default", "via", "100.127.77.1"] in cmds
    assert cmds[-1] == ["sysctl", "-w", "net.ipv4.ip_forward=1"]


def test_teardown_cuts_the_link_first():
    # The host veth is deleted FIRST: `ip netns del` does not destroy a
    # namespace that a process still occupies, and removing the nftables table
    # while that link exists would let it transit unfiltered.
    assert netns.teardown_commands() == [["ip", "link", "del", "pc-host"],
                                         ["ip", "netns", "del", "pc-offense"],
                                         ["nft", "delete", "table", "inet", "piratecrew"]]


def test_helper_script_is_hardened():
    lines = netns.HELPER_SCRIPT.splitlines()
    commands = [l for l in lines if l and not l.startswith("#")]
    # PATH fixed before any command: the script runs as root via sudo and must
    # not resolve nft/ip/setpriv in the caller's PATH.
    assert commands[:3] == ["set -eu", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "export PATH"]
    script = netns.HELPER_SCRIPT
    # Guard shared by both modes (--check and execution), before any `exec`.
    guard_end = script.index('if [ "${1:-}" = "--check" ]')
    assert "/run/netns/pc-offense" in script[:guard_end]
    assert "list chain inet piratecrew forward" in script[:guard_end]
    assert "list chain inet piratecrew input" in script[:guard_end]
    assert "exec " not in script[:guard_end]
    assert "export HOME USER LOGNAME" in script
    # WSL2: Windows interop (/run/WSL sockets) is masked BEFORE privileges
    # are dropped — otherwise `curl.exe` would run outside the namespace.
    assert "tmpfs /run/WSL" in script
    assert script.index("tmpfs /run/WSL") < script.index("setpriv --pdeathsig KILL --reuid")


# --------------------------------------------------------------------------- #
# D1 / Task 3: execution-mode hardening of HELPER_SCRIPT (ro repo, PID ns, code 99)
# --------------------------------------------------------------------------- #
def test_helper_levels_pass_sh_n():
    # P4: `sh -n` on EVERY nesting level, not only the outer string — a syntax error
    # inside a nested `sh -c '...'` body would otherwise reach the installed helper.
    import shutil
    import subprocess
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("no POSIX sh on this host")
    for level in (netns.HELPER_SCRIPT, netns._INNER_BODY, netns._PID1_SCRIPT):
        proc = subprocess.run([sh, "-n"], input=level, text=True, capture_output=True)
        assert proc.returncode == 0, proc.stderr


def test_helper_execution_mode_is_hardened():
    s = netns.HELPER_SCRIPT
    exec_part = s[s.index('if [ "${1:-}" = "--check" ]'):]
    assert "remount,ro,bind" in exec_part                                   # P3: anchor on the ro remount
    assert exec_part.index("remount,ro,bind") < exec_part.index("exec unshare")
    assert exec_part.count("unshare --pid --fork --kill-child --mount-proc") >= 2  # P1: probe + real exec
    assert "setpriv --pdeathsig KILL --reuid" in exec_part                  # R1: PID 1 is a waiting shell
    # R5: a distinct refusal message per step, each pinned to its code 99 (guards vs 98 drift)
    assert 'protected dir is /" 99' in exec_part
    assert 'repository not made read-only" 99' in exec_part
    assert 'pc-init true >/dev/null 2>&1 || refuse "processes not isolated" 99' in exec_part
    # P2: stderr discarded on the EXACT prep lines so the refusal leads (not merely "somewhere")
    assert '; } 2>/dev/null || refuse "repository not made read-only" 99' in exec_part
    # R4: refuse when the protected cwd is `/`, and BEFORE any bind (else `/` itself is bound ro)
    assert '"$PROT" != "/"' in exec_part
    assert exec_part.index('"$PROT" != "/"') < exec_part.index("mount --bind")
    # the isolation probe must run inside the read-only context
    assert exec_part.index("remount,ro,bind") < exec_part.index("pc-init true")
    # the embedded body is byte-for-byte the one `sh -n` validated
    import shlex
    assert shlex.quote(netns._INNER_BODY) in netns.HELPER_SCRIPT
    # F2 (R3 / question b): the work dir is re-verified with pwd -P after cd, so a swap of `work`
    # to a symlink between validation and mount cannot leave the cwd on the repository.
    assert '&& cd "$work" && [ "$(pwd -P)" = "$work" ]' in netns._INNER_BODY


def test_helper_hardens_case_insensitive_fs():
    # F1 (§13.3): on a case-insensitive fs (drvfs/9p under /mnt/c) the per-path ro bind is attached
    # to ONE spelling, so a case-alias of a dir stays writable. The helper reads $PROT's fs type and,
    # when it is NOT a case-sensitive type, remounts the WHOLE mount holding the repo read-only so
    # every alias goes through it. It MUST be remount,ro,BIND: without `bind` the flag would hit the
    # machine-wide filesystem.
    body = netns._INNER_BODY
    assert "stat -f -c %T" in body                       # reads the fs type of $PROT
    assert "ext2/ext3" in body                           # ext4 prints this; must stay allowlisted
    assert 'remount,ro,bind "$mnt"' in body              # whole-mount ro, scoped to the private ns
    assert 'remount,ro "$mnt"' not in body               # never a bind-less remount (machine-wide)
    assert '"$mnt" != "/"' in body                       # refuse rather than remount / read-only
    assert 'repository mount not made read-only" 99' in body


def test_workdir_reverify_idiom_passes_canonical_refuses_symlink(tmp_path):
    # F2 as BEHAVIOUR, not just text: run the helper's own idiom in a plain shell (no root, no
    # namespace). It must return 0 for a canonical dir — else EVERY armed-workdir mission would
    # refuse 99 (the id-vs-path bug class) — and non-zero for a symlinked one, which is the whole
    # point of the re-verify: `pwd -P` resolves the swap and the equality fails.
    import subprocess
    idiom = 'cd "$1" && [ "$(pwd -P)" = "$1" ]'
    real = tmp_path / "work"
    real.mkdir()
    assert subprocess.run(["sh", "-c", idiom, "_", str(real.resolve())]).returncode == 0
    link = tmp_path / "work_link"
    link.symlink_to(real)
    assert subprocess.run(["sh", "-c", idiom, "_", str(link)]).returncode != 0


def test_wsl_mask_discards_mount_stderr():
    # P2: the existing code-98 path must discard mount's own stderr too, or its message would
    # precede the refusal and run_isolated would miss the leading `pc-netns-exec:` prefix.
    assert "/run/WSL 2>/dev/null" in netns.HELPER_SCRIPT


# --------------------------------------------------------------------------- #
# Task 2: root setup (injected run / write)
# --------------------------------------------------------------------------- #
class _Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class _FakeRun:
    """Replaces subprocess.run: records (argv, input), runs nothing."""

    def __init__(self, fail_on=None, stdout="", returncode=0):
        self.calls = []
        self.fail_on = fail_on          # argv prefix that fails (returncode=1)
        self.stdout, self.returncode = stdout, returncode

    def __call__(self, argv, input=None, **kwargs):
        self.calls.append((list(argv), input))
        if self.fail_on and list(argv)[:len(self.fail_on)] == self.fail_on:
            return _Proc(1, "", "boom")
        return _Proc(self.returncode, self.stdout, "")


class _FakeWrite:
    def __init__(self):
        self.calls = []

    def __call__(self, path, content, mode):
        self.calls.append((path, content, mode))


@pytest.fixture
def fake_run():
    return _FakeRun()


@pytest.fixture
def fake_write():
    return _FakeWrite()


def test_up_loads_nft_before_creating_namespace(fake_run, fake_write):
    s = Scope.from_lines(["10.0.0.0/24"])
    netns.up(s, run=fake_run, write=fake_write)
    argvs = [c[0] for c in fake_run.calls]
    assert argvs.index(["nft", "-f", "-"]) < argvs.index(["ip", "netns", "add", "pc-offense"])
    assert fake_run.calls[argvs.index(["nft", "-f", "-"])][1] == netns.nft_ruleset(netns.scope_v4(s))


def test_up_is_idempotent_teardown_first(fake_run, fake_write):
    netns.up(Scope.from_lines(["10.0.0.0/24"]), run=fake_run, write=fake_write)
    teardown = netns.teardown_commands()
    assert [c[0] for c in fake_run.calls][:len(teardown)] == teardown


def test_up_survives_failing_initial_teardown(fake_write):
    # First `up`: there is nothing to tear down, `ip netns del` fails — that is not an error.
    run = _FakeRun(fail_on=["ip", "netns", "del"])
    netns.up(Scope.from_lines(["10.0.0.0/24"]), run=run, write=fake_write)
    assert ["ip", "netns", "add", "pc-offense"] in [c[0] for c in run.calls]


def test_up_writes_helper_resolv_and_sudoers(fake_run, fake_write):
    netns.up(Scope.from_lines(["10.0.0.0/24"]), dns="10.0.0.2", sudo_user="kali",
             run=fake_run, write=fake_write)
    files = {p: (c, m) for p, c, m in fake_write.calls}
    assert files["/usr/local/sbin/pc-netns-exec"] == (netns.HELPER_SCRIPT, 0o755)
    assert files["/etc/netns/pc-offense/resolv.conf"] == ("nameserver 10.0.0.2\n", 0o644)
    assert files["/etc/sudoers.d/piratecrew"] == (
        "kali ALL=(root) NOPASSWD: /usr/local/sbin/pc-netns-exec\n", 0o440)
    assert fake_run.calls[-1][0] == ["visudo", "-cf", "/etc/sudoers.d/piratecrew"]


def test_up_without_sudo_user_writes_no_sudoers(fake_run, fake_write):
    netns.up(Scope.from_lines(["10.0.0.0/24"]), run=fake_run, write=fake_write)
    assert "/etc/sudoers.d/piratecrew" not in [p for p, _c, _m in fake_write.calls]
    assert ["visudo", "-cf", "/etc/sudoers.d/piratecrew"] not in [c[0] for c in fake_run.calls]


def test_up_default_dns_is_empty_resolv(fake_run, fake_write):
    netns.up(Scope.from_lines(["10.0.0.0/24"]), run=fake_run, write=fake_write)
    assert ("/etc/netns/pc-offense/resolv.conf", "", 0o644) in fake_write.calls


def test_up_refuses_out_of_scope_dns_and_bad_sudo_user(fake_run, fake_write):
    s = Scope.from_lines(["10.0.0.0/24"])
    with pytest.raises(netns.NetnsError):
        netns.up(s, dns="8.8.8.8", run=fake_run, write=fake_write)
    with pytest.raises(netns.NetnsError):
        netns.up(s, dns="dc01.corp.local", run=fake_run, write=fake_write)   # literal IP required
    with pytest.raises(netns.NetnsError):
        netns.up(s, sudo_user="kali ALL=(ALL) ALL\nroot", run=fake_run, write=fake_write)
    assert fake_run.calls == [] and fake_write.calls == []


def test_up_refuses_scope_without_ipv4_before_any_command(fake_run, fake_write):
    with pytest.raises(netns.NetnsError):
        netns.up(Scope.from_lines(["fd00::/8"]), run=fake_run, write=fake_write)
    assert fake_run.calls == [] and fake_write.calls == []


def test_up_failure_tears_down(fake_write):
    run = _FakeRun(fail_on=["ip", "link", "add"])
    with pytest.raises(netns.NetnsError, match="ip link add"):
        netns.up(Scope.from_lines(["10.0.0.0/24"]), run=run, write=fake_write)
    teardown = netns.teardown_commands()
    assert [c[0] for c in run.calls][-len(teardown):] == teardown
    assert fake_write.calls == []


def test_up_nft_load_failure_creates_no_namespace(fake_write):
    run = _FakeRun(fail_on=["nft", "-f"])
    with pytest.raises(netns.NetnsError):
        netns.up(Scope.from_lines(["10.0.0.0/24"]), run=run, write=fake_write)
    assert ["ip", "netns", "add", "pc-offense"] not in [c[0] for c in run.calls]


def test_down_never_raises():
    def boom(argv, **kwargs):
        raise FileNotFoundError("ip")
    netns.down(run=boom)                       # missing binary: does not raise
    run = _FakeRun(fail_on=["ip"])
    netns.down(run=run)
    assert [c[0] for c in run.calls] == netns.teardown_commands()


def test_main_requires_root_and_linux(monkeypatch):
    monkeypatch.setattr(netns.sys, "platform", "win32")
    assert netns.main(["up"]) == 2
    monkeypatch.setattr(netns.sys, "platform", "linux")
    monkeypatch.setattr(netns.os, "geteuid", lambda: 1000, raising=False)
    assert netns.main(["up"]) == 2


# --------------------------------------------------------------------------- #
# Task 3: entering the namespace and verifying against the kernel
# --------------------------------------------------------------------------- #
# Real shape of `nft -j list set` (nftables 1.1.6): /32 as a string, CIDR as
# {"prefix"}, unaligned interval as {"range"}.
NFT_JSON = ('{"nftables":[{"metainfo":{"version":"1.1.6"}},{"set":{"family":"inet","name":"scope4",'
            '"table":"piratecrew","type":"ipv4_addr","flags":["interval"],"elem":['
            '"10.10.10.5",{"prefix":{"addr":"10.0.0.0","len":24}},{"range":["10.0.1.0","10.0.1.255"]}]}}]}')


@pytest.fixture
def linux(monkeypatch):
    monkeypatch.setattr(netns.sys, "platform", "linux")


def _run_json(out, returncode=0):
    return _FakeRun(stdout=out, returncode=returncode)


def test_installed_networks_parses_three_element_forms(linux):
    run = _run_json(NFT_JSON)
    nets = netns.installed_networks(run=run)
    assert [str(n) for n in nets] == ["10.0.0.0/23", "10.10.10.5/32"]
    assert run.calls[0][0][-2:] == ["/usr/local/sbin/pc-netns-exec", "--check"]


def test_installed_networks_empty_set_is_empty_list(linux):
    out = '{"nftables":[{"set":{"name":"scope4","table":"piratecrew"}}]}'
    assert netns.installed_networks(run=_run_json(out)) == []


@pytest.mark.parametrize("out", [
    "", "not json", "{}", '{"nftables":[{"metainfo":{}}]}',
    '{"nftables":[{"set":{"elem":[{"weird":1}]}}]}',
    '{"nftables":[{"set":{"elem":["not-an-ip"]}}]}',
    '{"nftables":[{"set":{"elem":[{"prefix":{"addr":"10.0.0.0"}}]}}]}',
    '{"nftables":[{"set":"not-an-object"}]}',
    '{"nftables":[{"set":{"elem":"not-a-list"}}]}',
    '{"nftables":[{"set":{"elem":[{"range":["10.0.0.9","10.0.0.1"]}]}}]}',
])
def test_installed_networks_fail_closed_on_unexpected_output(linux, out):
    with pytest.raises(netns.NetnsError):
        netns.installed_networks(run=_run_json(out))


def test_installed_networks_fail_closed_on_helper_failure(linux):
    import subprocess
    with pytest.raises(netns.NetnsError):
        netns.installed_networks(run=_run_json(NFT_JSON, returncode=97))

    def missing(argv, **kwargs):
        raise FileNotFoundError("sudo")
    with pytest.raises(netns.NetnsError):
        netns.installed_networks(run=missing)

    def slow(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 10)
    with pytest.raises(netns.NetnsError):
        netns.installed_networks(run=slow)


def test_verify_exact_match_only(linux):
    run = _run_json(NFT_JSON)
    netns.verify(Scope.from_lines(["10.0.0.0/23", "10.10.10.5"]), run=run)       # does not raise
    for lines in (["10.0.0.0/23"], ["10.0.0.0/23", "10.10.10.5", "10.9.9.9"], ["10.0.0.0/22", "10.10.10.5"]):
        with pytest.raises(netns.NetnsError, match="offense.netns up"):
            netns.verify(Scope.from_lines(lines), run=run)


def test_verify_refuses_scope_without_ipv4(linux):
    empty_set = '{"nftables":[{"set":{"name":"scope4","table":"piratecrew"}}]}'
    with pytest.raises(netns.NetnsError):
        netns.verify(Scope.from_lines(["fd00::/8"]), run=_run_json(empty_set))


def test_verify_refuses_off_linux_without_spawning(monkeypatch):
    monkeypatch.setattr(netns.sys, "platform", "win32")
    run = _run_json(NFT_JSON)
    with pytest.raises(netns.NetnsError):
        netns.verify(Scope.from_lines(["10.0.0.0/23", "10.10.10.5"]), run=run)
    assert run.calls == []


def test_wrap_by_euid(monkeypatch):
    monkeypatch.setattr(netns.os, "geteuid", lambda: 1000, raising=False)
    # Absolute path: `sudo` must not be resolved in a PATH that starts with a
    # user-writable directory (venv/bin).
    assert netns.wrap(["nmap", "x"]) == ["/usr/bin/sudo", "-n", "/usr/local/sbin/pc-netns-exec", "nmap", "x"]
    monkeypatch.setattr(netns.os, "geteuid", lambda: 0, raising=False)
    assert netns.wrap(["nmap", "x"]) == ["/usr/local/sbin/pc-netns-exec", "nmap", "x"]


def test_run_isolated_requires_scope_and_verify(monkeypatch):
    from scope import set_active_scope
    with pytest.raises(netns.NetnsError):
        netns.run_isolated(["id"])                                   # no active scope
    seen = []
    set_active_scope(Scope.from_lines(["10.0.0.0/24"]))
    monkeypatch.setattr(netns, "verify", lambda scope, run=None: None)
    monkeypatch.setattr(netns, "assert_helper_current", lambda read=None: None)
    monkeypatch.setattr(netns, "_cwd_is_repo_root", lambda root=None: True)
    monkeypatch.setattr(netns, "wrap", lambda argv, work_dir=None: ["W", *argv])
    monkeypatch.setattr("tools.registry._run_rc", lambda argv, timeout=120: seen.append((argv, timeout)) or (0, "ok"))
    monkeypatch.setenv("PATH", "/opt/tools:/usr/bin")
    assert netns.run_isolated(["id"], timeout=7) == "ok"
    # - `env PATH=...`: sudo resets the environment; the tool must be found
    #   in the mission's PATH (venv/bin, ~/.local/bin), like technique_available.
    # - `timeout -k 5 7`: the deadline is applied AFTER privileges are dropped;
    #   a non-root process cannot kill `sudo` (EPERM), hence not the subprocess.
    # - outer timeout 7 + 15: a mere safety net, it must never fire first.
    assert seen == [(["W", "env", "PATH=/opt/tools:/usr/bin", "timeout", "-k", "5", "7", "id"], 22)]


def test_run_isolated_path_fallback_when_unset(monkeypatch):
    from scope import set_active_scope
    seen = []
    set_active_scope(Scope.from_lines(["10.0.0.0/24"]))
    monkeypatch.setattr(netns, "verify", lambda scope, run=None: None)
    monkeypatch.setattr(netns, "assert_helper_current", lambda read=None: None)
    monkeypatch.setattr(netns, "_cwd_is_repo_root", lambda root=None: True)
    monkeypatch.setattr(netns, "wrap", lambda argv, work_dir=None: argv)
    monkeypatch.setattr("tools.registry._run_rc", lambda argv, timeout=120: seen.append(argv) or (0, "ok"))
    monkeypatch.delenv("PATH", raising=False)
    netns.run_isolated(["id"])
    assert seen[0][1] == "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def test_run_isolated_helper_refusal_is_not_a_tool_result(monkeypatch):
    # The helper script refused (namespace or filter vanished between verification
    # and execution): this is a block, not tool output — otherwise the
    # technique would be marked "tried" although nothing ran.
    from scope import set_active_scope
    set_active_scope(Scope.from_lines(["10.0.0.0/24"]))
    monkeypatch.setattr(netns, "verify", lambda scope, run=None: None)
    monkeypatch.setattr(netns, "assert_helper_current", lambda read=None: None)
    monkeypatch.setattr(netns, "_cwd_is_repo_root", lambda root=None: True)
    monkeypatch.setattr("tools.registry._run_rc",
                        lambda argv, timeout=120: (96, "pc-netns-exec: namespace pc-offense missing"))
    with pytest.raises(netns.NetnsError, match="namespace pc-offense missing.*offense.netns up"):
        netns.run_isolated(["id"])


def test_run_isolated_up_hint_only_on_repairable_refusals(monkeypatch):
    # O2 (§15.4): `up` reinstalls the namespace (96) and filter (97), so the retry hint belongs on
    # those refusals. A failed WSL mask (98) or isolation step (99) is NOT fixed by `up`; the hint
    # there would send the operator on a useless retry, so it is omitted.
    from scope import set_active_scope
    set_active_scope(Scope.from_lines(["10.0.0.0/24"]))
    monkeypatch.setattr(netns, "verify", lambda scope, run=None: None)
    monkeypatch.setattr(netns, "assert_helper_current", lambda read=None: None)
    monkeypatch.setattr(netns, "_cwd_is_repo_root", lambda root=None: True)

    def refusal(code, msg):
        monkeypatch.setattr("tools.registry._run_rc", lambda argv, timeout=120: (code, f"pc-netns-exec: {msg}"))
        with pytest.raises(netns.NetnsError) as ei:
            netns.run_isolated(["id"])
        return str(ei.value)

    assert "offense.netns up" in refusal(97, "nft filter piratecrew missing or incomplete")
    assert "offense.netns up" not in refusal(99, "repository not made read-only")
    assert "offense.netns up" not in refusal(98, "WSL interop cannot be masked")


def test_run_isolated_does_not_run_when_verify_fails(monkeypatch):
    from scope import set_active_scope
    set_active_scope(Scope.from_lines(["10.0.0.0/24"]))
    ran = []

    def refuse(scope, run=None):
        raise netns.NetnsError("different set")
    monkeypatch.setattr(netns, "verify", refuse)
    monkeypatch.setattr("tools.registry._run_rc", lambda argv, timeout=120: ran.append(argv) or (0, "ok"))
    with pytest.raises(netns.NetnsError):
        netns.run_isolated(["id"])
    assert ran == []


# --------------------------------------------------------------------------- #
# D1 / Task 5: ambient per-mission work dir, passed to wrap for the exec only
# --------------------------------------------------------------------------- #
def test_run_isolated_passes_ambient_workdir_to_wrap(monkeypatch):
    from scope import set_active_scope
    seen = {}
    set_active_scope(Scope.from_lines(["10.0.0.0/24"]))
    monkeypatch.setattr(netns, "verify", lambda s, run=None: None)
    monkeypatch.setattr(netns, "assert_helper_current", lambda read=None: None)
    monkeypatch.setattr(netns, "_cwd_is_repo_root", lambda root=None: True)
    monkeypatch.setattr(netns, "wrap", lambda argv, work_dir=None: seen.update(wd=work_dir) or ["W", *argv])
    monkeypatch.setattr("tools.registry._run_rc", lambda argv, timeout=120: (0, "ok"))
    netns.set_mission_workdir("x-1")
    try:
        assert netns.run_isolated(["id"]) == "ok"
    finally:
        netns.set_mission_workdir(None)
    assert seen["wd"] == "x-1"


def test_run_isolated_without_workdir_passes_none(monkeypatch):
    from scope import set_active_scope
    seen = {}
    set_active_scope(Scope.from_lines(["10.0.0.0/24"]))
    monkeypatch.setattr(netns, "verify", lambda s, run=None: None)
    monkeypatch.setattr(netns, "assert_helper_current", lambda read=None: None)
    monkeypatch.setattr(netns, "_cwd_is_repo_root", lambda root=None: True)
    monkeypatch.setattr(netns, "wrap", lambda argv, work_dir=None: seen.update(wd=work_dir) or ["W", *argv])
    monkeypatch.setattr("tools.registry._run_rc", lambda argv, timeout=120: (0, "ok"))
    netns.set_mission_workdir(None)
    netns.run_isolated(["id"])
    assert seen["wd"] is None


def test_run_isolated_refuses_when_cwd_is_not_repo_root(monkeypatch, tmp_path):
    # F3 (question d): launched from a cwd that is NOT the repository root, the read-only bind
    # would protect the wrong tree and scope.txt/the allowlist would be read elsewhere. Fail-closed.
    from scope import set_active_scope
    set_active_scope(Scope.from_lines(["10.0.0.0/24"]))
    monkeypatch.setattr(netns, "verify", lambda s, run=None: None)
    monkeypatch.setattr(netns, "assert_helper_current", lambda read=None: None)
    monkeypatch.setattr("tools.registry._run_rc", lambda argv, timeout=120: (0, "ok"))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(netns.NetnsError, match="repository root"):
        netns.run_isolated(["id"])


def test_check_path_never_receives_workdir(monkeypatch):
    # Even with an ambient work dir set, the --check scope read must NOT carry --workdir: it runs
    # at the OUTER helper level, before the namespace, where a work dir is meaningless (and never
    # validated). installed_networks must keep calling wrap(["--check"]) with no work_dir.
    import types
    captured = {}

    def fake_run(argv, capture_output=True, text=True, timeout=10):
        captured["argv"] = argv
        return types.SimpleNamespace(returncode=0, stdout='{"nftables": [{"set": {"elem": []}}]}', stderr="")
    netns.set_mission_workdir("x-1")
    try:
        netns.installed_networks(run=fake_run)
    finally:
        netns.set_mission_workdir(None)
    assert "--check" in captured["argv"]
    assert "--workdir" not in captured["argv"]


def test_unit_tests_cannot_spawn_real_processes(linux):
    # Suite safeguard: outside integration tests (`netns` marker), the module's
    # default launcher is neutralized by conftest — even on a Linux machine,
    # `pytest` runs neither sudo, nor ip, nor nft.
    import subprocess
    assert netns._spawn is not subprocess.run
    with pytest.raises(netns.NetnsError):
        netns.installed_networks()            # default launcher: refused, no process
    netns.down()                              # same, and never raises


def test_main_status(monkeypatch, capsys, linux):
    monkeypatch.setattr(netns, "installed_networks",
                        lambda run=None: [ipaddress.ip_network("10.0.0.0/24")])
    assert netns.main(["status"]) == 0
    assert "10.0.0.0/24" in capsys.readouterr().out

    def absent(run=None):
        raise netns.NetnsError("table missing")
    monkeypatch.setattr(netns, "installed_networks", absent)
    assert netns.main(["status"]) == 1
    assert "absent" in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# B1: timeout surfaced distinctly from "perimeter missing"
# --------------------------------------------------------------------------- #
def _fake_clock(*vals):
    """A `time.monotonic` stand-in returning the given values in order (t0, then t1)."""
    it = iter(vals)
    return lambda: next(it)


def _patch_run_isolated(monkeypatch, code, out, *, elapsed):
    """Set up run_isolated's world: active scope, no-op verify/wrap, a fake `_run_rc`
    returning `(code, out)`, and a fake clock showing `elapsed` seconds between its two reads."""
    from scope import set_active_scope
    set_active_scope(Scope.from_lines(["10.0.0.0/24"]))
    monkeypatch.setattr(netns, "verify", lambda scope, run=None: None)
    monkeypatch.setattr(netns, "assert_helper_current", lambda read=None: None)
    monkeypatch.setattr(netns, "_cwd_is_repo_root", lambda root=None: True)
    monkeypatch.setattr(netns, "wrap", lambda argv, work_dir=None: argv)
    monkeypatch.setattr("tools.registry._run_rc", lambda argv, timeout=120: (code, out))
    monkeypatch.setattr(netns, "_clock", _fake_clock(0.0, float(elapsed)))


def test_command_timeout_is_not_a_netns_error():
    # A deadline kill is NOT a missing perimeter: CommandTimeout must stay off the
    # NetnsError hierarchy, or execute_command would read it as blocked_no_netns.
    assert not issubclass(netns.CommandTimeout, netns.NetnsError)


def test_command_failed_hierarchy():
    # The non-perimeter failures share a base (`CommandFailed`) so the recon-path callers can
    # catch ONE type and a new failure mode never escapes to abort the mission (C1/C6/C9). The
    # base stays off the NetnsError hierarchy (else execute_command reads it as blocked_no_netns).
    assert issubclass(netns.CommandTimeout, netns.CommandFailed)
    assert issubclass(netns.CommandNotRunnable, netns.CommandFailed)
    assert not issubclass(netns.CommandFailed, netns.NetnsError)


def test_run_isolated_raises_command_timeout_on_124(monkeypatch):
    # GNU `timeout -k 5` kills the tool at the deadline (exit 124, or 137 after -k) AND the
    # deadline really elapsed: run_isolated surfaces that as CommandTimeout, not a result nor block.
    _patch_run_isolated(monkeypatch, 124, "partial banner", elapsed=120)
    with pytest.raises(netns.CommandTimeout, match="partial banner"):
        netns.run_isolated(["id"])                                    # default timeout 120


def test_run_isolated_raises_command_timeout_on_137(monkeypatch):
    # 137 (128+9) = KILL after `-k`, deadline elapsed: still an honest timeout.
    _patch_run_isolated(monkeypatch, 137, "", elapsed=126)
    with pytest.raises(netns.CommandTimeout):
        netns.run_isolated(["id"])


def test_run_isolated_early_124_is_the_tools_own_exit_code(monkeypatch):
    # C9: exit 124 LONG before the deadline is the tool's OWN exit code (GNU `timeout` passes a
    # command's exit code through), not a deadline kill — it must NOT become a CommandTimeout.
    _patch_run_isolated(monkeypatch, 124, "tool chose 124", elapsed=1)
    assert netns.run_isolated(["id"]) == "tool chose 124"


def test_run_isolated_early_137_is_a_signal_kill_not_done(monkeypatch):
    # C9: exit 137 before the deadline = killed by a signal (OOM / external SIGKILL), not a clean
    # result — an honest failure, never 'done', and NOT mislabelled a timeout.
    _patch_run_isolated(monkeypatch, 137, "", elapsed=1)
    with pytest.raises(netns.CommandFailed) as ei:
        netns.run_isolated(["id"])
    assert not isinstance(ei.value, netns.CommandTimeout)


def test_run_isolated_127_binary_not_runnable(monkeypatch):
    # C6: GNU `timeout` could not exec the chosen binary (127 = not found): a wrapper name or an
    # uninstalled tool reached execution. Honest CommandNotRunnable, never a tool result ('done').
    _patch_run_isolated(monkeypatch, 127, "timeout: failed to run command", elapsed=0)
    with pytest.raises(netns.CommandNotRunnable):
        netns.run_isolated(["id"])


def test_run_isolated_126_binary_not_executable(monkeypatch):
    # C6: exit 126 = binary found but not executable. Same honest status.
    _patch_run_isolated(monkeypatch, 126, "", elapsed=0)
    with pytest.raises(netns.CommandNotRunnable):
        netns.run_isolated(["id"])


def test_run_isolated_deadline_compares_against_integer_timeout(monkeypatch):
    # C9: GNU `timeout` receives str(int(timeout)); a fractional timeout must still read a real
    # deadline kill as a timeout (elapsed >= int(timeout)), not fall through to a 'done' result.
    _patch_run_isolated(monkeypatch, 124, "banner", elapsed=2)
    with pytest.raises(netns.CommandTimeout):
        netns.run_isolated(["id"], timeout=2.9)


# --------------------------------------------------------------------------- #
# D1 / R2: refuse a stale installed helper (fail-closed)
# --------------------------------------------------------------------------- #
def test_assert_helper_current_passes_when_identical():
    # Installed helper byte-identical to HELPER_SCRIPT: nothing raised.
    netns.assert_helper_current(read=lambda p: netns.HELPER_SCRIPT)


def test_assert_helper_current_raises_when_different():
    # A stale helper (old code, or `up` run from another tree) would run commands
    # unprotected and silent (D1 §12 R2): refuse, pointing at `offense.netns up`.
    with pytest.raises(netns.NetnsError, match="offense.netns up"):
        netns.assert_helper_current(read=lambda p: netns.HELPER_SCRIPT + "\n# drift")


def test_assert_helper_current_raises_when_absent():
    def missing(p):
        raise FileNotFoundError(p)
    with pytest.raises(netns.NetnsError):
        netns.assert_helper_current(read=missing)


# --------------------------------------------------------------------------- #
# D1 / Task 4: --workdir validation (R3, tested WITHOUT root) + wrap plumbing
# --------------------------------------------------------------------------- #
_NEEDS_POSIX = pytest.mark.skipif(
    shutil.which("sh") is None or not hasattr(os, "getuid"),
    reason="needs a POSIX shell and getuid",
)


def _run_validate(prot, sudo_uid, wid):
    """Run the _VALIDATE_WORKDIR fragment as the current (non-root) user, like the helper
    does: PROT and SUDO_UID passed EXPLICITLY in the environment (D1 §12.5)."""
    env = dict(os.environ, PROT=str(prot), SUDO_UID=str(sudo_uid))
    return subprocess.run(["/bin/sh", "-c", netns._VALIDATE_WORKDIR, "pc-workdir", wid],
                          env=env, text=True, capture_output=True)


@_NEEDS_POSIX
def test_validate_workdir_accepts_owned_canonical_dir(tmp_path):
    prot = os.path.realpath(str(tmp_path))
    work = os.path.join(prot, "missions", "m-1", "work")
    os.makedirs(work)
    proc = _run_validate(prot, os.getuid(), "m-1")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == work


@_NEEDS_POSIX
def test_validate_workdir_rejects_illegal_chars(tmp_path):
    proc = _run_validate(os.path.realpath(str(tmp_path)), os.getuid(), "m;rm")
    assert proc.returncode == 99
    assert proc.stderr.startswith("pc-netns-exec:")


@_NEEDS_POSIX
def test_validate_workdir_rejects_slash(tmp_path):
    proc = _run_validate(os.path.realpath(str(tmp_path)), os.getuid(), "a/b")
    assert proc.returncode == 99


@_NEEDS_POSIX
def test_validate_workdir_rejects_dotdot(tmp_path):
    proc = _run_validate(os.path.realpath(str(tmp_path)), os.getuid(), "..")
    assert proc.returncode == 99


@_NEEDS_POSIX
def test_validate_workdir_rejects_missing_dir(tmp_path):
    proc = _run_validate(os.path.realpath(str(tmp_path)), os.getuid(), "ghost")
    assert proc.returncode == 99


@_NEEDS_POSIX
def test_validate_workdir_rejects_symlink_component(tmp_path):
    prot = os.path.realpath(str(tmp_path))
    outside = os.path.join(prot, "outside")
    os.makedirs(outside)
    os.makedirs(os.path.join(prot, "missions", "m-1"))
    os.symlink(outside, os.path.join(prot, "missions", "m-1", "work"))
    proc = _run_validate(prot, os.getuid(), "m-1")
    assert proc.returncode == 99


@_NEEDS_POSIX
def test_validate_workdir_rejects_wrong_owner(tmp_path):
    prot = os.path.realpath(str(tmp_path))
    os.makedirs(os.path.join(prot, "missions", "m-1", "work"))
    proc = _run_validate(prot, os.getuid() + 1, "m-1")   # SUDO_UID != the dir's owner
    assert proc.returncode == 99


def test_wrap_inserts_workdir_directive_before_argv():
    cmd = netns.wrap(["nmap", "-sV", "t"], work_dir="m-1")
    i = cmd.index(netns.HELPER_PATH)
    assert cmd[i + 1:i + 3] == ["--workdir", "m-1"]   # directive first, ahead of the tool argv
    assert cmd[i + 3:] == ["nmap", "-sV", "t"]


def test_wrap_without_workdir_has_no_directive():
    assert "--workdir" not in netns.wrap(["nmap", "-sV", "t"])
