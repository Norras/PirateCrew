from scope import Scope
from state.world_model import WorldModel


def _world():
    w = WorldModel(scope=Scope.from_lines(["10.0.0.1/32"]))
    w.add_service("10.0.0.1", 80, name="http")
    w.add_service("10.0.0.1", 8080, name="http")
    return w


def test_add_vector_then_vectors_for():
    w = _world()  # scope contenant 10.0.0.1
    v = w.add_vector("10.0.0.1", 80, "http", "url-param", "prod.php?id=1", param="id")
    assert v.param == "id" and v.method == "GET"
    assert w.vectors_for("10.0.0.1", "http", 80) == [v]


def test_add_vector_dedup_on_host_port_service_path_param():
    w = _world()
    a = w.add_vector("10.0.0.1", 80, "http", "url-param", "prod.php?id=1", param="id")
    b = w.add_vector("10.0.0.1", 80, "http", "url-param", "prod.php?id=1", param="id")
    assert a is b and len(w.vectors_for("10.0.0.1", "http", 80)) == 1


def test_vectors_for_is_port_scoped():
    w = _world()
    w.add_vector("10.0.0.1", 80, "http", "url-param", "a.php?x=1", param="x")
    w.add_vector("10.0.0.1", 8080, "http", "url-param", "b.php?y=1", param="y")
    assert len(w.vectors_for("10.0.0.1", "http", 80)) == 1
    assert len(w.vectors_for("10.0.0.1", "http", 8080)) == 1


def test_to_dict_serializes_vectors():
    w = _world()
    w.add_vector("10.0.0.1", 80, "http", "url-param", "p.php?id=1", param="id")
    assert w.to_dict()["vectors"][0]["param"] == "id"


import pytest
from state.world_model import vector_rejection_reason

BAD_PATHS = [
    "p.php?id=1 --proxy x", "-oN/tmp/x", "/abs.php?id=1", "a//b.php?id=1",
    "a@evil/p.php?id=1", "http://evil/p.php?id=1", "../p.php?id=1",
    "p.php?id=$(id)", "p.php?id=`id`", "p.php?id=1;id", "", 'p.php?id="1"',
    "p.php?a=1&b=2", "p\\x.php?id=1", "p.php?id=1\n", "h:80/p.php?id=1",
    "p.php?a=1?b=2",
]


@pytest.mark.parametrize("path", BAD_PATHS)
def test_rejects_attack_paths(path):
    assert vector_rejection_reason(path, "id") is not None


@pytest.mark.parametrize("path,param", [
    ("prod.php?id=1", "id"), ("app/p.php?id=1", "id"), ("search.php?q=a%20b", "q"),
    ("p.php?items[]=1", "items[]"),
])
def test_accepts_valid(path, param):
    assert vector_rejection_reason(path, param) is None


@pytest.mark.parametrize("param", ["", "a b", "id;x", "$(x)", "a&b", "-x=",
                                   "--os-shell", "-x", "-"])
def test_rejects_bad_param(param):
    # a leading '-' would render as an option-like argv token in `-p {param}`
    assert vector_rejection_reason("p.php?id=1", param) is not None


@pytest.mark.parametrize("method", ["GET --proxy x", "GET;id", "g$(x)", "G E T", ""])
def test_rejects_bad_method(method):
    assert vector_rejection_reason("p.php?id=1", "id", method) is not None


@pytest.mark.parametrize("method", ["GET", "POST", "get", "Put"])
def test_accepts_valid_method(method):
    assert vector_rejection_reason("p.php?id=1", "id", method) is None


def test_add_vector_returns_none_when_rejected(vworld):
    assert vworld.add_vector("10.0.0.1", 80, "http", "url-param", "-x?id=1", param="id") is None
    assert vworld.add_vector("10.0.0.1", 80, "http", "url-param", "p.php?id=1 --proxy x", param="id") is None
    assert vworld.add_vector("10.0.0.1", 80, "http", "url-param", "p.php?id=1", param="a b") is None
    assert vworld.vectors == []


def test_add_vector_rejects_bad_port_and_unknown_service(vworld):
    assert vworld.add_vector("10.0.0.1", 0, "http", "url-param", "p.php?id=1", param="id") is None
    assert vworld.add_vector("10.0.0.1", -1, "http", "url-param", "p.php?id=1", param="id") is None
    assert vworld.add_vector("10.0.0.1", 80, "ftp", "url-param", "p.php?id=1", param="id") is None
    assert vworld.add_vector("10.0.0.1", 8080, "http", "url-param", "p.php?id=1", param="id") is None
    assert vworld.add_vector("10.0.0.9", 80, "http", "url-param", "p.php?id=1", param="id") is None
    assert "10.0.0.9" not in vworld.hosts and vworld.vectors == []


def test_add_vector_dedup_includes_method(vworld):
    a = vworld.add_vector("10.0.0.1", 80, "http", "url-param", "p.php?id=1", param="id")
    b = vworld.add_vector("10.0.0.1", 80, "http", "url-param", "p.php?id=1", param="id", method="POST")
    assert a is not b and len(vworld.vectors) == 2
