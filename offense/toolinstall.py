"""On-demand tool installation under operator approval.

Mission-time (non-root) side: validate a package name and request its
installation through the sudoers helper ``/usr/local/sbin/pc-install``. The
helper itself is posed once as root (see ``install_helper``). The operator
confirms every install in the REPL; this module never runs a shell.
"""
import os
import re
import shutil
import subprocess
import sys

PC_INSTALL_BIN = "/usr/local/sbin/pc-install"
PC_INSTALL_SUDOERS = "/etc/sudoers.d/piratecrew-install"

# Debian package name: starts alphanumeric; middle may hold + . - _ ; ENDS in an
# alphanumeric or '+' — NEVER a trailing '-' (apt reads `pkg-` as REMOVE) nor a
# trailing '.' (apt treats it as a regex, triggering mass-install). 1..63 chars.
# A *format* guard (A2), NOT an allowlist: `tool` can come from the LLM author and
# is unvalidated elsewhere, and it reaches `apt-get install -- <pkg>` run as root.
_PKG_RE = re.compile(r"^[a-z0-9]([a-z0-9+._-]{0,61}[a-z0-9+])?$")
# Kept byte-identical in the pc-install helper (_HELPER_SCRIPT) — change both.
_PKG_RE_SH = "^[a-z0-9]([a-z0-9+._-]{0,61}[a-z0-9+])?$"


def valid_package_name(name: str) -> bool:
    """True if `name` is a well-formed Debian install target: no shell
    metacharacter, no space, no path, no uppercase, and no trailing `-`/`.`
    (apt remove / regex modifiers that survive `--`)."""
    return bool(_PKG_RE.match(name or ""))


# A plausible command token (binary / interpreter name): starts alphanumeric,
# then letters/digits/`. _ + -`. Broader than a Debian package name (mixed case
# allowed) but still a SINGLE token — no space, parenthesis, slash or shell meta.
_TOOL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")


def valid_tool_name(name: str) -> bool:
    """True if `name` is a single command token (e.g. ``nmap``, ``python3``,
    ``g++``). Empty → False. Guards the LLM author's ``tool`` field: a prose
    description (``"ssh-username-enum (python script / …)"``) can never be on
    PATH and would make the technique block forever (and spin the mission)."""
    return bool(_TOOL_RE.match(name or ""))


def install_tool(pkg: str, run=subprocess.run, which=shutil.which) -> dict:
    """Request ``apt-get install -y <pkg>`` through the sudoers helper, in argv
    (never a shell). Validates the name first. Never raises.

    Returns ``{"status": "installed"|"failed", "detail": str}``. A rc-0 install
    whose binary is still NOT on PATH afterwards (package name != binary name,
    e.g. python3-impacket) is reported "failed" so the tool is set aside and the
    operator is not re-prompted every cycle (A3)."""
    if not valid_package_name(pkg):
        return {"status": "failed", "detail": f"invalid package name: {pkg!r}"}
    try:
        proc = run(["sudo", "-n", PC_INSTALL_BIN, pkg],
                   capture_output=True, text=True)
    except Exception as exc:  # noqa: BLE001 - sudo/helper absent, OSError...: never raise
        return {"status": "failed", "detail": f"{type(exc).__name__}: {exc}"}
    if getattr(proc, "returncode", 1) != 0:
        return {"status": "failed", "detail": f"rc={getattr(proc, 'returncode', '?')}"}
    if which(pkg) is None:
        return {"status": "failed", "detail": f"installed but {pkg!r} still not on PATH"}
    return {"status": "installed", "detail": ""}


# The helper posed once as root. It re-validates the package name (defense in
# depth, A2) and runs apt-get in argv — no shell expansion of the argument.
_HELPER_SCRIPT = """\
#!/bin/sh
# pc-install: posed once as root; invoked only through sudoers by the non-root
# PirateCrew REPL. Installs a single, name-validated package. Do not edit by hand.
set -eu
pkg="${1:?pc-install: package required}"
printf '%s' "$pkg" | grep -qE '^[a-z0-9]([a-z0-9+._-]{0,61}[a-z0-9+])?$' || {
    echo "pc-install: invalid package name" >&2
    exit 2
}
exec apt-get install -y -- "$pkg"
"""


def _visudo_check(path: str) -> bool:
    """True if `visudo -c` accepts the sudoers file at `path`."""
    try:
        return subprocess.run(["visudo", "-cf", path]).returncode == 0
    except Exception:  # noqa: BLE001 - visudo absent: treat as invalid
        return False


def install_helper(user: str, bin_path: str = PC_INSTALL_BIN,
                   sudoers_path: str = PC_INSTALL_SUDOERS,
                   check=_visudo_check) -> str:
    """Pose the pc-install helper (0755) + a sudoers drop-in (0440) granting
    `user` NOPASSWD on exactly that absolute path. Root one-shot. Validates the
    drop-in with `check` (visudo -c); on failure it removes the drop-in and
    raises RuntimeError, so no invalid sudoers file is ever left behind.
    Returns `bin_path`."""
    with open(bin_path, "w", newline="\n") as f:
        f.write(_HELPER_SCRIPT)
    os.chmod(bin_path, 0o755)
    # The rule always targets the REAL absolute path, never a test override.
    with open(sudoers_path, "w", newline="\n") as f:
        f.write(f"{user} ALL=(root) NOPASSWD: {PC_INSTALL_BIN}\n")
    os.chmod(sudoers_path, 0o440)
    if not check(sudoers_path):
        try:
            os.remove(sudoers_path)
        except OSError:
            pass
        raise RuntimeError(f"visudo rejected {sudoers_path}; drop-in removed")
    return bin_path


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "install-helper":
        user = (argv[1] if len(argv) > 1
                else os.environ.get("SUDO_USER") or os.environ.get("USER") or "root")
        path = install_helper(user)
        print(f"[pc-install] helper posed at {path}, sudoers granted to {user}.")
        return 0
    print("usage: python -m offense.toolinstall install-helper [user]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

