"""Shared pytest fixtures (project root)."""

import pytest

import scope
from offense import netns
from scope import Scope


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "netns: network perimeter integration test (Linux + root + PIRATECREW_NETNS_IT=1)")
    config.addinivalue_line(
        "markers",
        "real_identify: exercises the real _tls_http_probe / nmap_identify (with injected doubles)")


@pytest.fixture(autouse=True)
def _no_real_identification(request, monkeypatch):
    """Unit tests never open a TLS connection nor run nmap -sV, unless `real_identify`."""
    if request.node.get_closest_marker("real_identify") is None:
        import orchestrator
        monkeypatch.setattr(orchestrator, "_tls_http_probe", lambda h, p, timeout=3.0: (False, False))
        monkeypatch.setattr(orchestrator, "nmap_identify",
                            lambda pairs, **kw: ({}, "disabled in unit tests"))


def _no_real_process(argv, **kwargs):
    raise FileNotFoundError("real processes are disabled in unit tests")


@pytest.fixture(autouse=True)
def _isolate_scope_state(request, monkeypatch, tmp_path):
    """No active scope leaks from one test to the next (fail-closed by default).

    Refusals logged during tests go to a temporary file, not to the
    operator's real audit.log.

    Outside integration tests (`netns` marker), the network perimeter's
    process launcher is neutralized: the suite never runs sudo/ip/nft,
    even on a Linux machine where the namespace is in place.
    """
    if request.node.get_closest_marker("netns") is None:
        monkeypatch.setattr(netns, "_spawn", _no_real_process)
    monkeypatch.setattr(scope, "AUDIT_LOG", str(tmp_path / "audit.log"))
    scope.set_active_scope(None)
    yield
    scope.set_active_scope(None)


@pytest.fixture(autouse=True)
def _isolate_allowlist(monkeypatch, tmp_path):
    """The operator tool-allowlist file points at a per-test temp path (absent by default), so no
    test reads or appends to the real catalog/operator/allowed-tools.txt (A1/A2)."""
    from offense import tool_allowlist
    monkeypatch.setattr(tool_allowlist, "ALLOWED_TOOLS_PATH", str(tmp_path / "allowed-tools.txt"))


@pytest.fixture
def local_scope():
    return Scope.from_lines(["127.0.0.1/32"])


@pytest.fixture
def vworld():
    """World with 10.0.0.1 in scope and an http service on port 80."""
    from state.world_model import WorldModel
    w = WorldModel(scope=Scope.from_lines(["10.0.0.1/32"]))
    w.add_service("10.0.0.1", 80, name="http")
    return w
