"""Scope enforced at the network level (network namespace + nftables).

Commands on the deterministic offensive path run in a dedicated network
namespace whose only exit is a veth pair. On the host side, an nftables table
lets through only packets whose DESTINATION IP is in the set fed from the
scope. The kernel decides: how the host is written in the command (decimal,
hexadecimal, trailing dot, twisted URL...) no longer matters.

The filter sits in the host's `forward` hook, not in the namespace: a tool
that emits over AF_PACKET bypasses an `output` hook, but not a veth.

Setup (root): `sudo python -m offense.netns up`. Re-run after any change
to scope.txt.
"""
import argparse
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time

from scope import Scope, ScopeError, get_active_scope, load_scope

NS_NAME = "pc-offense"
HOST_IF = "pc-host"
NS_IF = "pc-ns"
# Internal host <-> namespace link (the two ends of the veth pair). Taken from the
# carrier-grade shared range (100.64.0.0/10, RFC 6598) rather than a private
# range: a scope covering 10/8, 172.16/12 or 192.168/16 does not overlap it.
LINK_NET = "100.127.77.0/30"
HOST_ADDR = "100.127.77.1"
NS_ADDR = "100.127.77.2"
NFT_TABLE = "piratecrew"
NFT_SET = "scope4"
HELPER_PATH = "/usr/local/sbin/pc-netns-exec"
SUDOERS_PATH = "/etc/sudoers.d/piratecrew"

# Default process launcher. Single injection point: the functions take
# `run=None` and fall back to it, which lets the test suite neutralize it in one
# go (conftest) — no unit test runs sudo/ip/nft.
_spawn = subprocess.run

# Monotonic clock, injected like `_spawn` so the suite can simulate elapsed time without real
# sleeps. run_isolated uses it to tell a real deadline kill (124/137 after the deadline elapsed)
# from a tool's own 124/137 exit code, which GNU `timeout` passes straight through.
_clock = time.monotonic

_LINK_PREFIXLEN = LINK_NET.split("/")[1]
_RESOLV_PATH = f"/etc/netns/{NS_NAME}/resolv.conf"
_SUDO_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]*$")

# Helper script installed as root by `up`. It is the ONLY command the sudoers
# rule allows: it enters the namespace, then drops back to the calling user
# (setpriv) before executing — no root execution is granted.
#
# - PATH is fixed up front: the script runs as root, so it must not resolve
#   nft/ip/setpriv in the caller's PATH (sudoers without secure_path).
# - The guard applies to BOTH modes (--check and execution): namespace present
#   (code 96) and blocking rules present in the forward and input chains
#   (code 97). Checking only the set's contents is not enough: an
#   `nft flush table` keeps the set but empties the chains (policy accept).
# - After dropping privileges, HOME/USER/LOGNAME are the caller's
#   (sudo reset them); the tool's PATH is passed by `run_isolated`.
# - WSL2: a Windows binary (curl.exe...) launched from Linux runs on the
#   Windows side, outside any network namespace. Interop goes through sockets
#   under /run/WSL: they are masked by an empty tmpfs, inside the private
#   mount namespace that `ip netns exec` creates (nothing changes for the rest
#   of the system), before dropping privileges. Masking impossible: code 98.
# - D1: inside that private mount namespace, the repository root (the current
#   directory under the launch-from-root invariant) is bind-remounted read-only,
#   so a tool cannot write to scope.txt, the allowlist, the code, the venv, the
#   logs or the state; the command then runs in a private PID namespace with a
#   fresh /proc, isolating its processes. A single refusal code 99 covers every
#   step of this isolation (cwd is /, repo not made read-only, processes not
#   isolated). An exec cannot report its own failure, so a probe runs the whole
#   isolation chain on `true` first and refuses 99 if it fails.

# PID-1 script of the private PID namespace: unshare/setpriv exec THIS waiting shell,
# which runs the command and exits with its status. `timeout` must NOT be PID 1 (on recent
# coreutils it fails before exec), so a plain shell is PID 1 and `timeout` runs as its
# child — the 124/137/126/127 exit codes then reach run_isolated unchanged.
_PID1_SCRIPT = '"$@"; exit $?'

# Validation of the optional `--workdir <id>` directive (D1 / R3), run as a child `sh -c` with
# PROT and SUDO_UID passed EXPLICITLY (D1 §12.5: PROT is not exported, and the authoritative
# identity is $uid — 0 when SUDO_UID is absent, not the ambient env var). Isolated as its own
# fragment so the suite can exercise it WITHOUT root on temp dirs (P5). On success it prints the
# canonical work-dir path; a bad id, a non-canonical path (symlink component), a missing dir or a
# wrong owner is refused 99. Each refusal keeps the leading `pc-netns-exec:` prefix.
_VALIDATE_WORKDIR = """id="${1:-}"
[ -n "${PROT:-}" ] || { echo "pc-netns-exec: workdir PROT unset" >&2; exit 99; }
[ -n "$id" ] || { echo "pc-netns-exec: workdir id empty" >&2; exit 99; }
case "$id" in
    */*|.|..) echo "pc-netns-exec: workdir id is not a bare name" >&2; exit 99 ;;
esac
case "$id" in
    *[!A-Za-z0-9._-]*) echo "pc-netns-exec: workdir id has illegal characters" >&2; exit 99 ;;
esac
dir="$PROT/missions/$id/work"
real=$(realpath -e "$dir" 2>/dev/null) || { echo "pc-netns-exec: workdir missing" >&2; exit 99; }
[ "$real" = "$dir" ] || { echo "pc-netns-exec: workdir not canonical" >&2; exit 99; }
owner=$(stat -c %u "$dir" 2>/dev/null) || { echo "pc-netns-exec: workdir unstatable" >&2; exit 99; }
[ "$owner" = "${SUDO_UID:-0}" ] || { echo "pc-netns-exec: workdir not owned by caller" >&2; exit 99; }
printf '%s' "$dir"
"""

# Body run inside the namespace (its own `sh -c`), after the 96/97 guard. In order: mask
# WSL interop (98); refuse if the protected cwd is `/` (99, R4); bind-remount the repository
# root (the cwd) read-only (99 if impossible), and on a case-insensitive fs the whole mount
# holding it too (99 if impossible, F1); probe the full isolation chain on `true` and
# refuse 99 if it fails (an exec cannot report its own failure); then exec the command in a
# private PID namespace, privileges dropped by setpriv. Every prep command discards its own
# stderr so a refusal keeps the leading `pc-netns-exec:` prefix run_isolated scans for.
_INNER_BODY = """uid="$1"
gid="$2"
shift 2
refuse() { echo "pc-netns-exec: $1" >&2; exit "$2"; }
if [ -d /run/WSL ]; then
    mount -t tmpfs -o ro,nosuid,nodev,noexec tmpfs /run/WSL 2>/dev/null || refuse "WSL interop cannot be masked" 98
fi
PROT=$(pwd -P)
[ "$PROT" != "/" ] || refuse "protected dir is /" 99
{ mount --bind "$PROT" "$PROT" && mount -o remount,ro,bind "$PROT" && cd "$PROT"; } 2>/dev/null || refuse "repository not made read-only" 99
# F1: a case-insensitive fs (drvfs/9p under /mnt/c) attaches the ro bind above to ONE spelling, so a
# case-alias of a dir stays writable. Remount the WHOLE mount that holds the repo read-only -- every
# alias goes through it. MUST be remount,ro,bind: without `bind` the flag would hit the machine-wide
# fs. A case-sensitive type (the allowlist) needs none of this; the per-path bind already covers it.
fstype=$(stat -f -c %T "$PROT" 2>/dev/null)
case "$fstype" in
    ext2/ext3|xfs|btrfs|tmpfs|overlayfs) : ;;
    *) mnt=$(stat -c %m "$PROT" 2>/dev/null)
       { [ -n "$mnt" ] && [ "$mnt" != "/" ] && mount -o remount,ro,bind "$mnt"; } 2>/dev/null || refuse "repository mount not made read-only" 99 ;;
esac
if [ "${1:-}" = "--workdir" ]; then
    work=$(PROT="$PROT" SUDO_UID="$uid" /bin/sh -c @@VALIDATE@@ pc-workdir "${2:-}") || exit "$?"
    { mount --bind "$work" "$work" && mount -o remount,rw,nosuid,nodev,noexec,bind "$work" && cd "$work" && [ "$(pwd -P)" = "$work" ]; } 2>/dev/null || refuse "workdir not made writable" 99
    shift 2
fi
unshare --pid --fork --kill-child --mount-proc setpriv --pdeathsig KILL --reuid "$uid" --regid "$gid" --init-groups -- /bin/sh -c @@PID1@@ pc-init true >/dev/null 2>&1 || refuse "processes not isolated" 99
exec unshare --pid --fork --kill-child --mount-proc setpriv --pdeathsig KILL --reuid "$uid" --regid "$gid" --init-groups -- /bin/sh -c @@PID1@@ pc-init "$@"
""".replace("@@PID1@@", shlex.quote(_PID1_SCRIPT)).replace("@@VALIDATE@@", shlex.quote(_VALIDATE_WORKDIR))

HELPER_SCRIPT = """#!/bin/sh
# Installed by `python -m offense.netns up`. Do not edit by hand.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
refuse() {
    echo "pc-netns-exec: $1" >&2
    exit "$2"
}
[ -e /run/netns/pc-offense ] || refuse "namespace pc-offense missing" 96
nft list chain inet piratecrew forward 2>/dev/null | grep -Eq 'iifname "pc-host" counter .*drop' || refuse "nft filter piratecrew missing or incomplete" 97
nft list chain inet piratecrew input 2>/dev/null | grep -Eq 'iifname "pc-host" drop' || refuse "nft filter piratecrew missing or incomplete" 97
if [ "${1:-}" = "--check" ]; then
    exec nft -j list set inet piratecrew scope4
fi
uid="${SUDO_UID:-0}"
gid="${SUDO_GID:-0}"
USER="$(getent passwd "$uid" | cut -d: -f1)"
HOME="$(getent passwd "$uid" | cut -d: -f6)"
LOGNAME="$USER"
export HOME USER LOGNAME
exec ip netns exec pc-offense /bin/sh -c @@INNER@@ pc-netns-exec "$uid" "$gid" "$@"
""".replace("@@INNER@@", shlex.quote(_INNER_BODY))


class NetnsError(Exception):
    """Namespace missing, not matching the active scope, or setup impossible."""


class CommandFailed(Exception):
    """A command was launched in the intact namespace but produced no usable result: it was
    killed (by its deadline or a signal) or its binary could not be executed. Deliberately NOT a
    `NetnsError` — the perimeter held; mapping it to `blocked_no_netns` would be a lie. The
    recon-path callers (`nmap_discover`, `nmap_identify`) catch THIS base, so a new failure mode
    never escapes to abort the mission (C1 / C6 / C9)."""


class CommandTimeout(CommandFailed):
    """Killed by its deadline (GNU `timeout`, exit 124, or 137 after -k) once the deadline had
    actually elapsed: the command simply ran too long."""


class CommandNotRunnable(CommandFailed):
    """The chosen binary could not be executed (GNU `timeout` exit 126 = found but not executable,
    127 = not found): a wrapper name or an uninstalled tool reached execution. An honest execution
    error, never 'done' (C6)."""


def scope_v4(scope: Scope) -> list[ipaddress.IPv4Network]:
    """IPv4 scope entries, merged and sorted (IPv6 ignored: not enforced at
    the network level in v1, the namespace has no IPv6)."""
    v4 = [n for n in scope.networks if n.version == 4]
    return sorted(ipaddress.collapse_addresses(v4))


_LOOPBACK = ipaddress.ip_network("127.0.0.0/8")


def loopback_entries(scope: Scope) -> list[str]:
    """IPv4 scope entries located in 127.0.0.0/8. From inside the namespace,
    these addresses refer to ITS OWN loopback (empty), not the machine's: the
    offensive path cannot reach the host's local services there."""
    return [str(n) for n in scope_v4(scope) if n.overlaps(_LOOPBACK)]


def loopback_warning(scope: Scope) -> str | None:
    """Warning to display if the scope contains the loopback, otherwise None."""
    entries = loopback_entries(scope)
    if not entries:
        return None
    return (f"[NETNS] Warning: {', '.join(entries)} is the loopback. Inside the namespace, "
            "that is the namespace's own (empty) loopback, not this machine's: the "
            "offensive path cannot reach its local services. For a local lab, give the "
            "target its own address: `sudo python -m offense.lab up`.")


def _element(net: ipaddress.IPv4Network) -> str:
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def nft_ruleset(networks: list[ipaddress.IPv4Network]) -> str:
    """Complete nftables script, loaded in a single transaction by `nft -f -`.

    The `table ... {}` / `delete table ...` preamble makes loading idempotent
    and atomic: the old ruleset is replaced in one go, with no window where
    the namespace would transit unfiltered.
    """
    if not networks:
        raise NetnsError("Scope has no IPv4 entry: nothing to allow at the network level.")
    link = ipaddress.ip_network(LINK_NET)
    for net in networks:
        if net.overlaps(link):
            raise NetnsError(
                f"Scope entry {net} overlaps the namespace's internal link ({LINK_NET})."
            )
    elements = ", ".join(_element(n) for n in networks)
    return f"""table inet {NFT_TABLE} {{}}
delete table inet {NFT_TABLE}
table inet {NFT_TABLE} {{
    set {NFT_SET} {{
        type ipv4_addr
        flags interval
        auto-merge
        elements = {{ {elements} }}
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{HOST_IF}" ip daddr @{NFT_SET} accept
        iifname "{HOST_IF}" limit rate 10/second log prefix "PC_OOS "
        iifname "{HOST_IF}" counter drop
        oifname "{HOST_IF}" ct state established,related accept
        oifname "{HOST_IF}" drop
    }}
    chain input {{
        type filter hook input priority filter; policy accept;
        iifname "{HOST_IF}" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {LINK_NET} oifname != "{HOST_IF}" masquerade
    }}
}}
"""


def setup_commands() -> list[list[str]]:
    """Commands (root) creating the namespace and its veth link, in order."""
    in_ns = ["ip", "netns", "exec", NS_NAME]
    return [
        ["ip", "netns", "add", NS_NAME],
        ["ip", "link", "add", HOST_IF, "type", "veth", "peer", "name", NS_IF],
        ["ip", "link", "set", NS_IF, "netns", NS_NAME],
        ["ip", "addr", "add", f"{HOST_ADDR}/{_LINK_PREFIXLEN}", "dev", HOST_IF],
        ["ip", "link", "set", HOST_IF, "up"],
        [*in_ns, "ip", "addr", "add", f"{NS_ADDR}/{_LINK_PREFIXLEN}", "dev", NS_IF],
        [*in_ns, "ip", "link", "set", NS_IF, "up"],
        [*in_ns, "ip", "link", "set", "lo", "up"],
        [*in_ns, "sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1"],
        [*in_ns, "ip", "route", "add", "default", "via", HOST_ADDR],
        ["sysctl", "-w", "net.ipv4.ip_forward=1"],
    ]


def teardown_commands() -> list[list[str]]:
    """Teardown commands (root), in order.

    The host veth goes FIRST. `ip netns del` only removes the name: if a
    command is still running in the namespace, the namespace survives with its
    link. Deleting one end destroys the pair even in that case — the running
    command loses the network BEFORE the nftables table is removed, and a
    following `up` does not trip over a leftover `pc-host`.
    """
    return [
        ["ip", "link", "del", HOST_IF],
        ["ip", "netns", "del", NS_NAME],
        ["nft", "delete", "table", "inet", NFT_TABLE],
    ]


# --------------------------------------------------------------------------- #
# Setup / teardown (root)
# --------------------------------------------------------------------------- #
def _write_root_file(path: str, content: str, mode: int) -> None:
    """Write `content` to `path` (parent directory created), atomically,
    with permissions `mode`. LF line endings regardless of the OS."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _try(run, argv: list[str]) -> None:
    """Run a command whose failure does not matter (teardown)."""
    try:
        run(argv, capture_output=True, text=True)
    except Exception:  # missing binary, etc.: a teardown never raises
        pass


def _must(run, argv: list[str], stdin: str | None = None) -> None:
    """Run a command that MUST succeed; otherwise NetnsError (command + stderr)."""
    try:
        proc = run(argv, input=stdin, capture_output=True, text=True)
    except OSError as exc:
        raise NetnsError(f"Cannot run command: {' '.join(argv)} ({exc})") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip()
        raise NetnsError(f"Failed: {' '.join(argv)}" + (f" — {detail}" if detail else ""))


def down(run=None) -> None:
    """Tear down the namespace and the nftables table. Never raises."""
    run = run or _spawn
    for argv in teardown_commands():
        _try(run, argv)


def up(scope: Scope, dns: str | None = None, sudo_user: str | None = None,
       run=None, write=_write_root_file) -> None:
    """Set up the filtered namespace for `scope` (root). Idempotent.

    Everything is validated BEFORE the first command. The nftables rules are
    loaded before the namespace is created: it never exists without a filter.
    A failure along the way tears down what was created, then raises NetnsError.
    """
    run = run or _spawn
    networks = scope_v4(scope)
    ruleset = nft_ruleset(networks)                       # raises if empty / overlapping
    resolv = ""
    if dns is not None:
        try:
            dns_ip = ipaddress.IPv4Address(dns)
        except ValueError as exc:
            raise NetnsError(f"--dns expects a literal IPv4: {dns!r}") from exc
        if not any(dns_ip in net for net in networks):
            raise NetnsError(f"Resolver {dns} is out of scope: refused.")
        resolv = f"nameserver {dns_ip}\n"
    if sudo_user is not None and not _SUDO_USER_RE.match(sudo_user):
        raise NetnsError(f"Invalid sudo user name: {sudo_user!r}")

    down(run)                                             # start from a clean state
    try:
        _must(run, ["nft", "-f", "-"], stdin=ruleset)
        for argv in setup_commands():
            _must(run, argv)
        try:
            write(_RESOLV_PATH, resolv, 0o644)
            write(HELPER_PATH, HELPER_SCRIPT, 0o755)
            if sudo_user is not None:
                write(SUDOERS_PATH, f"{sudo_user} ALL=(root) NOPASSWD: {HELPER_PATH}\n", 0o440)
        except OSError as exc:
            raise NetnsError(f"Cannot write file: {exc}") from exc
        if sudo_user is not None:
            try:
                _must(run, ["visudo", "-cf", SUDOERS_PATH])
            except NetnsError:
                try:
                    os.remove(SUDOERS_PATH)               # never leave an invalid sudoers file
                except OSError:
                    pass
                raise
    except NetnsError:
        down(run)
        raise


# --------------------------------------------------------------------------- #
# Entering the namespace and verification (PirateCrew process, non-root)
# --------------------------------------------------------------------------- #
_UP_HINT = "run `sudo python -m offense.netns up` then retry"
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_HELPER_REFUSAL = "pc-netns-exec:"   # prefix of the helper script's refusals (stderr)


def _is_root() -> bool:
    return getattr(os, "geteuid", lambda: -1)() == 0


# Per-mission writable work dir (D1): None = repository fully read-only (the strict default).
# run_isolated reads it and passes it to wrap for the tool exec ONLY; the orchestrator sets it
# per mission and clears it in a finally. Module state, like _spawn / _clock.
_mission_workdir: str | None = None


def set_mission_workdir(mission_id: str | None) -> None:
    """Arm (None clears) the per-mission work dir for the next run_isolated calls: the BARE
    mission id. The helper rebuilds the path as <repo>/missions/<id>/work from its OWN PROT and
    this validated id — a caller-supplied full path is refused (it is not a bare name)."""
    global _mission_workdir
    _mission_workdir = mission_id


def get_mission_workdir() -> str | None:
    """The armed mission id (bare name), or None when the repository must stay fully read-only."""
    return _mission_workdir


def wrap(argv: list[str], work_dir: str | None = None) -> list[str]:
    """Prefix `argv` so it runs in the namespace via the helper script
    (`sudo -n` if the process is not root: never a password prompt).
    `sudo` is called by its absolute path: a mission's PATH often starts
    with a directory writable by the user (venv/bin).

    With `work_dir` set, a `--workdir <id>` directive is inserted right after the helper path,
    ahead of the command: the helper validates and mounts `<repo>/missions/<id>/work` writable
    and runs the command there. Without it the repository stays fully read-only. The directive
    is never added on the `--check` path (that caller passes no `work_dir`)."""
    prefix = [] if _is_root() else ["/usr/bin/sudo", "-n"]
    directive = ["--workdir", work_dir] if work_dir is not None else []
    return [*prefix, HELPER_PATH, *directive, *argv]


def _element_networks(elem) -> list[ipaddress.IPv4Network]:
    """Networks of an nftables set element (JSON). Unknown shape -> ValueError."""
    if isinstance(elem, str):
        return [ipaddress.IPv4Network(elem)]
    if isinstance(elem, dict) and set(elem) == {"prefix"}:
        prefix = elem["prefix"]
        return [ipaddress.IPv4Network(f"{prefix['addr']}/{prefix['len']}")]
    if isinstance(elem, dict) and set(elem) == {"range"}:
        first, last = elem["range"]
        return list(ipaddress.summarize_address_range(
            ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)))
    raise ValueError(f"unexpected set element: {elem!r}")


def installed_networks(run=None) -> list[ipaddress.IPv4Network]:
    """Networks actually allowed by the KERNEL (nftables set), merged and sorted.

    Reads the set via the helper script (`--check`). Fail-closed: any missing,
    unreadable or unexpectedly shaped output raises NetnsError — never a set
    "assumed to conform"."""
    run = run or _spawn
    argv = wrap(["--check"])
    try:
        proc = run(argv, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        raise NetnsError(f"Network scope unreadable ({type(exc).__name__}: {exc})") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip()
        raise NetnsError(f"Network scope missing (code {proc.returncode})"
                         + (f" — {detail}" if detail else ""))
    try:
        data = json.loads(proc.stdout)
        sets = [obj["set"] for obj in data["nftables"] if isinstance(obj, dict) and "set" in obj]
        if len(sets) != 1:
            raise ValueError(f"{len(sets)} set(s) in the nft output")
        networks: list[ipaddress.IPv4Network] = []
        for elem in sets[0].get("elem", []):
            networks.extend(_element_networks(elem))
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise NetnsError(f"Unexpected nft output ({exc})") from exc
    return sorted(ipaddress.collapse_addresses(networks))


def verify(scope: Scope, run=None) -> None:
    """Raise NetnsError if the kernel's set is not EXACTLY the `scope`."""
    if sys.platform != "linux":
        raise NetnsError("Network scope unavailable outside Linux (network namespaces).")
    expected = scope_v4(scope)
    if not expected:
        raise NetnsError("Scope has no IPv4 entry: nothing is allowed at the network level.")
    try:
        installed = installed_networks(run)
    except NetnsError as exc:
        raise NetnsError(f"{exc} — {_UP_HINT}.") from exc
    if installed != expected:
        raise NetnsError(
            f"The installed network scope ({', '.join(map(str, installed)) or 'empty'}) does "
            f"not match the active scope ({', '.join(map(str, expected))}) — {_UP_HINT}.")


def _read_installed_helper(path: str) -> str:
    """Raw text of the installed helper (LF preserved), for the freshness check."""
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


def assert_helper_current(read=None) -> None:
    """Refuse if the installed helper differs from HELPER_SCRIPT (D1 / R2).

    Code and installed helper can drift (two trees, an `up` run from the old one). With new
    code and an old helper, a command would run WITHOUT the read-only / PID isolation and
    without saying so. Fail-closed: compared on every run_isolated call; any difference or an
    unreadable file raises NetnsError (nothing runs). `read` is injectable for the tests."""
    read = read or _read_installed_helper
    try:
        installed = read(HELPER_PATH)
    except OSError as exc:
        raise NetnsError(f"Helper script unreadable ({exc}) — {_UP_HINT}.") from exc
    if installed != HELPER_SCRIPT:
        raise NetnsError(f"Installed helper is out of date — {_UP_HINT}.")


_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _cwd_is_repo_root(root: str | None = None) -> bool:
    """True iff the current working directory IS the repository root (D1 / F3). `run_isolated`
    refuses otherwise: the read-only bind protects whatever `pwd -P` turns out to be, and scope.txt
    and the operator allowlist are read relative to the cwd — a cwd elsewhere would leave the real
    repository writable, silently. Root is injectable for the tests."""
    try:
        return os.path.samefile(os.getcwd(), root or _REPO_ROOT)
    except OSError:
        return False


def run_isolated(argv: list[str], timeout: int = 120) -> str:
    """Run `argv` in the filtered namespace, after verifying the scope.

    The verification is redone on EVERY call (no cache): a modified scope.txt
    or a table deleted mid-mission blocks from the very next command.

    Raises `NetnsError` when the scope/namespace is not in place (nothing is run). When the
    command ran but yielded no usable result it raises a `CommandFailed`: `CommandTimeout` on a
    real deadline kill (124/137 once the deadline has elapsed), `CommandNotRunnable` when the
    binary could not be executed (126/127), or a bare `CommandFailed` on an early 137 (a signal
    killed it before the deadline). Otherwise returns the output — including an early 124, which
    is the tool's own exit code passed through by `timeout`."""
    scope = get_active_scope()
    if scope is None:
        raise NetnsError("No active scope: execution refused.")
    verify(scope)
    assert_helper_current()   # R2: refuse a stale installed helper — nothing runs
    if not _cwd_is_repo_root():   # F3: the ro protection and scope.txt are relative to the cwd
        raise NetnsError("Execution refused: launch from the repository root "
                         "(the read-only protection and scope.txt are relative to it).")
    from tools.registry import _run_rc  # lazy: avoids an import cycle
    # What follows runs AFTER the helper script drops privileges:
    # - `env PATH=...` gives the tool the mission's PATH back (sudo reset it),
    #   the very one `technique_available` used to find it;
    # - `timeout -k 5` applies the deadline where it can be: a non-root
    #   process cannot kill `sudo` (EPERM), so subprocess's own timeout alone
    #   would hang the mission. The outer timeout (+15 s) is only a safety net.
    inner = ["env", f"PATH={os.environ.get('PATH') or _DEFAULT_PATH}",
             "timeout", "-k", "5", str(int(timeout)), *argv]
    t0 = _clock()
    code, out = _run_rc(wrap(inner, work_dir=get_mission_workdir()), timeout + 15)
    elapsed = _clock() - t0
    if out.startswith(_HELPER_REFUSAL):
        # The helper refused, nothing ran — a block, not tool output. `up` reinstalls a missing
        # namespace (96) or filter (97), so the retry hint belongs there; a failed mask (98) or
        # isolation step (99) is not fixed by `up`, so the hint is omitted for those (O2 §15.4).
        hint = f" — {_UP_HINT}." if code in (96, 97) else ""
        raise NetnsError(f"{out}{hint}")
    if code in (124, 137) and elapsed >= int(timeout):
        # GNU `timeout -k 5` killed the tool at the deadline (124 = TERM, 137 = KILL after -k)
        # AND the deadline really elapsed: an honest timeout — not a tool result, not a block.
        # C9: the elapsed check matters because `timeout` passes a command's OWN exit code
        # through — a tool exiting 124/137 well before the deadline is not a deadline kill.
        # int(timeout) is the deadline `timeout` actually got (str(int(timeout)) above).
        raise CommandTimeout(out or f"command timed out after {timeout}s")
    if code == 137:
        # C9: exit 137 BEFORE the deadline = killed by a signal (OOM, external SIGKILL), not a
        # clean exit — reported honestly rather than as 'done' (chantier B). An early 124 falls
        # through on purpose: it is the tool's own exit code, returned with its output.
        raise CommandFailed(out or "command killed by a signal (exit 137) before its deadline")
    if code in (126, 127):
        # C6: GNU `timeout` could not exec the chosen binary (126 = found but not executable,
        # 127 = not found). A wrapper name or an uninstalled tool reached execution: an honest
        # execution error, never a tool result ('done').
        raise CommandNotRunnable(out or f"binary not runnable (exit {code}: not found or not executable)")
    return out


def main(argv: list[str] | None = None) -> int:
    """CLI: `python -m offense.netns {up,down,status} [--scope scope.txt] [--dns IP]`
    (`up` and `down` as root)."""
    parser = argparse.ArgumentParser(
        prog="python -m offense.netns",
        description="Network scope of the offensive path (namespace + nftables).")
    parser.add_argument("action", choices=["up", "down", "status"])
    parser.add_argument("--scope", default="scope.txt", help="scope file (default: scope.txt)")
    parser.add_argument("--dns", default=None, help="in-scope IPv4 resolver visible from the namespace")
    args = parser.parse_args(argv)

    if sys.platform != "linux":
        print("offense.netns: Linux only (network namespaces).", file=sys.stderr)
        return 2
    if args.action == "status":
        try:
            installed = installed_networks()
        except NetnsError as exc:
            print(f"[NETNS] absent — {exc}")
            return 1
        print(f"[NETNS] active — allowed egress: {', '.join(map(str, installed)) or 'none'}")
        return 0
    if not _is_root():
        print("offense.netns: must be run as root (sudo python -m offense.netns ...).", file=sys.stderr)
        return 2

    if args.action == "down":
        down()
        print(f"[NETNS] Namespace {NS_NAME} and table {NFT_TABLE} torn down.")
        return 0
    try:
        scope = load_scope(args.scope)
        up(scope, dns=args.dns, sudo_user=os.environ.get("SUDO_USER"))
    except (ScopeError, NetnsError) as exc:
        print(f"[NETNS] Setup refused: {exc}", file=sys.stderr)
        return 1
    print(f"[NETNS] Namespace {NS_NAME} in place — allowed egress: "
          f"{', '.join(str(n) for n in scope_v4(scope))}")
    warning = loopback_warning(scope)
    if warning:
        print(warning)
    return 0


if __name__ == "__main__":
    sys.exit(main())
