from scope import Scope
from state.world_model import WorldModel
from tools import registry
from tools.registry import make_report_finding_tool


def _world():
    return WorldModel(scope=Scope.from_lines(["10.0.0.1/32"]))


def test_report_finding_vector_records_vector():
    w = _world()
    w.add_service("10.0.0.1", 80, name="http")
    tool = make_report_finding_tool(w)
    tool.invoke({"kind": "vector", "host": "10.0.0.1", "port": 80, "service": "http",
                 "vector_kind": "url-param", "path": "prod.php?id=1", "param": "id"})
    assert w.vectors_for("10.0.0.1", "http", 80)[0].param == "id"


def test_report_finding_vector_empty_path_records_nothing():
    w = _world()
    make_report_finding_tool(w).invoke({"kind": "vector", "host": "10.0.0.1",
                 "port": 80, "service": "http", "vector_kind": "endpoint", "path": ""})
    assert w.vectors_for("10.0.0.1", "http", 80) == []


def test_report_finding_vector_audit_has_no_path(tmp_path, monkeypatch):
    log = tmp_path / "audit.log"
    monkeypatch.setattr(registry, "AUDIT_LOG", str(log))
    w = _world()
    make_report_finding_tool(w).invoke({"kind": "vector", "host": "10.0.0.1",
                 "port": 80, "service": "http", "vector_kind": "url-param",
                 "path": "prod.php?id=1", "param": "id", "detail": "secretdetail"})
    text = log.read_text(encoding="utf-8")
    assert "vector host=10.0.0.1 port=80 service=http" in text
    assert "prod.php" not in text and "id=1" not in text and "secretdetail" not in text


def test_report_finding_vector_invalid_path_is_rejected():
    w = _world()
    w.add_service("10.0.0.1", 80, name="http")
    out = make_report_finding_tool(w).invoke({"kind": "vector", "host": "10.0.0.1",
                 "port": 80, "service": "http", "vector_kind": "endpoint",
                 "path": "../etc/passwd", "param": "id"})
    assert out.startswith("rejected:") and "recorded" not in out
    assert w.vectors_for("10.0.0.1", "http", 80) == []


def test_report_finding_vector_empty_path_is_rejected():
    out = make_report_finding_tool(_world()).invoke({"kind": "vector", "host": "10.0.0.1",
                 "port": 80, "service": "http", "vector_kind": "endpoint", "path": ""})
    assert out.startswith("rejected:")


def test_report_finding_vector_unknown_service_is_rejected():
    w = _world()
    out = make_report_finding_tool(w).invoke({"kind": "vector", "host": "10.0.0.1",
                 "port": 80, "service": "http", "vector_kind": "url-param",
                 "path": "p.php?id=1", "param": "id"})
    assert out.startswith("rejected:")
