from scope import Scope
from state.world_model import WorldModel
from catalog import Technique
from orchestrator import _dry_services, _author_context


def _world():
    return WorldModel(scope=Scope.from_lines(["10.0.0.1/32"]))


def _world_with_service(host, port, name):
    w = _world()
    w.add_service(host, port, name=name)
    return w


def _tech(tid, service, requires=()):
    return Technique(id=tid, name=tid, domain="web", service=service,
                     requires=set(requires), tool="curl",
                     command_template="curl http://{target}:{port}/", success_signal="",
                     provided_by="operator")


def _vector_tech(tid, service,
                 template="sqlmap -u http://{target}:{port}/{path} -p {param} --batch"):
    return Technique(id=tid, name=tid, domain="web", service=service, requires={"vector"},
                     tool="sqlmap", command_template=template, success_signal="",
                     provided_by="operator")


def test_dry_services_includes_service_with_vectors_and_no_vector_technique():
    w = _world_with_service("10.0.0.1", 80, "http")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "p.php?id=1", param="id")
    cat = [_tech("http.get", "http", requires=[])]  # no vector technique
    assert "http" in _dry_services(w, cat, planned=[])


def test_dry_services_excludes_service_already_covered_by_vector_technique():
    w = _world_with_service("10.0.0.1", 80, "http")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "p.php?id=1", param="id")
    cat = [_vector_tech("web.sqli", "http")]
    assert "http" not in _dry_services(w, cat, planned=[])


def test_author_context_lists_vector_kinds_without_runtime_values():
    w = _world_with_service("10.0.0.1", 80, "http")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "secret.php?id=1", param="id")
    ctx = _author_context(w, "http")
    assert "url-param" in ctx and "secret.php" not in ctx and "id=1" not in ctx
