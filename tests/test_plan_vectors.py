from scope import Scope
from state.world_model import WorldModel, Vector
from catalog import Technique
from orchestrator import (_requires_satisfied, _render_subs, _render_template,
                          _task_inputs_fp, plan_tasks)


def _world():
    return WorldModel(scope=Scope.from_lines(["10.0.0.1/32"]))


def _world_with_service(host, port, name):
    w = _world()
    w.add_service(host, port, name=name)
    return w


def _vec(path, param, port=80):
    return Vector(host="10.0.0.1", port=port, service="http", vector_kind="url-param",
                  path=path, param=param)


def _vector_tech(tid, service,
                 template="sqlmap -u http://{target}:{port}/{path} -p {param} --batch"):
    return Technique(id=tid, name=tid, domain="web", service=service, requires={"vector"},
                     tool="sqlmap", command_template=template, success_signal="",
                     provided_by="operator")


def test_requires_vector_gating():
    w = _world_with_service("10.0.0.1", 80, "http")
    assert _requires_satisfied(w, "10.0.0.1", "http", {"vector"}, port=80) is False
    w.add_vector("10.0.0.1", 80, "http", "url-param", "p.php?id=1", param="id")
    assert _requires_satisfied(w, "10.0.0.1", "http", {"vector"}, port=80) is True


def test_plan_tasks_fans_one_task_per_vector():
    w = _world_with_service("10.0.0.1", 80, "http")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "a.php?x=1", param="x")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "b.php?y=1", param="y")
    tasks = plan_tasks(w, [_vector_tech("web.sqli", "http")])
    assert len(tasks) == 2
    assert {t["context"]["param"] for t in tasks} == {"x", "y"}
    assert len({t["inputs_fp"] for t in tasks}) == 2


def test_plan_tasks_does_not_cross_ports():
    w = _world_with_service("10.0.0.1", 80, "http")
    w.add_service("10.0.0.1", 8080, name="http")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "a.php?x=1", param="x")
    tasks = plan_tasks(w, [_vector_tech("web.sqli", "http")])
    assert [t["port"] for t in tasks] == [80]


def test_plan_tasks_skips_tried_vector_only():
    w = _world_with_service("10.0.0.1", 80, "http")
    v1 = w.add_vector("10.0.0.1", 80, "http", "url-param", "a.php?x=1", param="x")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "b.php?y=1", param="y")
    tech = _vector_tech("web.sqli", "http")
    fp = _task_inputs_fp(w, "http", {"vector"}, v1)
    w.mark_technique("10.0.0.1", "http", tech.id, fp, port=80)
    tasks = plan_tasks(w, [tech])
    assert {t["context"]["param"] for t in tasks} == {"y"}


def test_render_subs_fills_path_and_param():
    subs = _render_subs("10.0.0.1", 80, None, {"path": "p.php?id=1", "param": "id"})
    assert subs["path"] == "p.php?id=1" and subs["param"] == "id"


def test_task_inputs_fp_distinguishes_vectors():
    v1, v2 = _vec("a.php?x=1", "x"), _vec("b.php?y=1", "y")
    assert _task_inputs_fp(_world(), "http", {"vector"}, v1) != _task_inputs_fp(_world(), "http", {"vector"}, v2)


def test_rendered_metachar_path_is_blocked_not_run():
    from offense.guardrails import shell_metachar
    rendered = _render_template("sqlmap -u http://{target}:{port}/{path} -p {param} --batch",
                                "10.0.0.1", 80, context={"path": "p.php?x=1&y=2", "param": "x"})
    assert shell_metachar(rendered)


def test_method_distinguishes_vectors_same_path_param():
    w = _world_with_service("10.0.0.1", 80, "http")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "a.php", param="x", method="GET")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "a.php", param="x", method="POST")
    tasks = plan_tasks(w, [_vector_tech("web.sqli", "http")])
    assert len(tasks) == 2
    assert {t["context"]["method"] for t in tasks} == {"GET", "POST"}
    assert len({t["inputs_fp"] for t in tasks}) == 2


def test_render_subs_exposes_method():
    subs = _render_subs("10.0.0.1", 80, None, {"path": "a.php", "param": "x", "method": "POST"})
    assert subs["method"] == "POST"
