"""Operator-approved binary allowlist — persistent, mission-independent (A1).

A plain-text file (one binary per line, ``#`` comments) that the operator grows by
authorising a tool in the REPL (A2/A3). It is deliberately NOT a catalog file:
``catalog/loader.py`` only globs ``*.yaml``, so this ``.txt`` is never parsed as
techniques. Every line is VALIDATED on load — a single command token, never a
deny-listed interpreter/shell/wrapper — so a hand-edited ``bash`` or a malformed
entry can never widen the agentic executor's barrier (the deny list always wins).
"""
import os

from offense.guardrails import INTERPRETERS_DENY
from offense.toolinstall import valid_tool_name

# Module variable, re-read on EVERY call so a test fixture can redirect it like
# ``scope.AUDIT_LOG``. Default: the operator's local, git-ignored file.
ALLOWED_TOOLS_PATH = os.path.join("catalog", "operator", "allowed-tools.txt")


def _valid(name: str) -> bool:
    """A loadable/writable entry: a single command token that is NOT a deny-listed
    interpreter/shell/wrapper. The deny list wins — the file can never re-enable one."""
    return valid_tool_name(name) and name.lower() not in INTERPRETERS_DENY


def load_allowed_tools(path=None) -> set[str]:
    """The operator-authorised binaries (lowercased). Absent file → empty set; never raises.
    Blank lines, ``#`` comments and invalid or deny-listed names are dropped."""
    p = path or ALLOWED_TOOLS_PATH
    try:
        # utf-8-sig: tolerate a BOM (Windows editors) so the first entry is not lost. A file that
        # is not decodable text at all (e.g. UTF-16 from PowerShell `>>`) is an empty set, never a
        # crash — the contract is "never raises".
        with open(p, "r", encoding="utf-8-sig") as fh:
            raw = fh.read()
    except (OSError, UnicodeError):
        return set()
    out = set()
    for line in raw.splitlines():
        name = line.strip()
        if not name or name.startswith("#"):
            continue
        if _valid(name):
            out.add(name.lower())
    return out


def add_allowed_tool(name, path=None) -> None:
    """Authorise ``name`` for future missions: append it to the allowlist file (atomic, LF),
    deduplicated. A no-op for an invalid, deny-listed or already-present name. Never raises."""
    if not _valid(name):
        return
    p = path or ALLOWED_TOOLS_PATH
    token = name.lower()
    if token in load_allowed_tools(p):
        return
    try:
        existing = ""
        try:
            with open(p, "r", encoding="utf-8-sig") as fh:
                existing = fh.read()
        except OSError:
            existing = ""
        except UnicodeError:
            # C3: file exists but is not decodable text — do NOT clobber it with a single token;
            # the per-mission tool_allowed(via=prompt) evidence still admits the tool for this run.
            return
        if existing and not existing.endswith("\n"):
            existing += "\n"
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(existing + token + "\n")
        os.replace(tmp, p)   # atomic swap
    except OSError:
        return
