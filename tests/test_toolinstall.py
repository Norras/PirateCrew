"""Tests for offense.toolinstall: package-name validation + install_tool."""
import pytest

import offense.toolinstall as ti


def test_valid_package_name_accepts_debian_names():
    assert ti.valid_package_name("ncat")
    assert ti.valid_package_name("python3-impacket")
    assert ti.valid_package_name("g++")


def test_valid_package_name_rejects_dangerous():
    for bad in ["", "Ncat", "a b", "a;b", "a|b", "a/b", "a$b", "-x", ".x", "x" * 64]:
        assert not ti.valid_package_name(bad), bad


def test_valid_package_name_rejects_apt_expressions():
    # apt treats a trailing '-' as REMOVE and a trailing '.' as a regex trigger,
    # even after `--`. Those must never pass (the name flows to apt as root).
    for bad in ["ufw-", "apparmor-", "aspell.", "libfoo-", "a.", "a_"]:
        assert not ti.valid_package_name(bad), bad
    # but legitimate names ending in alnum or '+' (install modifier) stay valid
    for good in ["g++", "python3-impacket", "python3.11", "ncat"]:
        assert ti.valid_package_name(good), good


def test_install_tool_runs_argv_on_valid_name():
    calls = []

    def run(argv, **kw):
        calls.append((argv, kw))

        class R:
            returncode = 0
        return R()

    assert ti.install_tool("ncat", run=run, which=lambda _b: "/usr/bin/ncat")["status"] == "installed"
    assert calls[0][0] == ["sudo", "-n", "/usr/local/sbin/pc-install", "ncat"]
    assert calls[0][1].get("shell", False) is False


def test_install_tool_installed_but_tool_still_absent_is_failed():
    # apt returns rc 0 but the binary is still not on PATH (package name != binary
    # name, e.g. python3-impacket). Must be 'failed' so the tool is set aside and
    # the operator is not re-prompted every cycle (A3 / termination).
    class R:
        returncode = 0
    out = ti.install_tool("python3-impacket", run=lambda *a, **k: R(), which=lambda _b: None)
    assert out["status"] == "failed"


def test_install_tool_invalid_name_never_calls_run():
    def run(*a, **k):
        raise AssertionError("must not run")

    assert ti.install_tool("a;b", run=run)["status"] == "failed"


def test_install_tool_nonzero_and_exception_are_failed():
    class R:
        returncode = 7

    assert ti.install_tool("ncat", run=lambda *a, **k: R())["status"] == "failed"

    def boom(*a, **k):
        raise FileNotFoundError("sudo")

    assert ti.install_tool("ncat", run=boom)["status"] == "failed"


def test_install_helper_writes_script_and_valid_sudoers(tmp_path):
    binp = tmp_path / "pc-install"
    sudo = tmp_path / "piratecrew-install"
    checked = []
    ti.install_helper("kali", bin_path=str(binp), sudoers_path=str(sudo),
                      check=lambda p: checked.append(p) or True)
    script = binp.read_text()
    assert script.startswith("#!")
    assert "apt-get install -y" in script
    assert "[a-z0-9]" in script                 # shell-side re-validation (A2)
    assert sudo.read_text().strip() == "kali ALL=(root) NOPASSWD: /usr/local/sbin/pc-install"
    assert checked == [str(sudo)]               # visudo -c ran on the drop-in


def test_install_helper_rejects_invalid_sudoers(tmp_path):
    binp = tmp_path / "pc-install"
    sudo = tmp_path / "piratecrew-install"
    with pytest.raises(RuntimeError):
        ti.install_helper("kali", bin_path=str(binp), sudoers_path=str(sudo),
                          check=lambda p: False)       # visudo -c fails
    assert not sudo.exists()                           # no invalid sudoers left behind


def test_valid_tool_name_accepts_commands_rejects_prose():
    # The LLM author's `tool` must be a single command token, not a prose
    # description (which can never be on PATH and would livelock the mission).
    for good in ["nmap", "python3", "smbclient", "john", "gobuster", "g++"]:
        assert ti.valid_tool_name(good), good
    for bad in ["", "ssh-username-enum (python script / metasploit auxiliary/scanner/ssh/ssh_enumusers)",
                "a b", "x/y", "a;b", "-x"]:
        assert not ti.valid_tool_name(bad), bad
