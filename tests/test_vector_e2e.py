import yaml

from scope import Scope
from state.world_model import WorldModel
from catalog.loader import _technique_from_dict
from orchestrator import _render_template, plan_tasks


def _world_with_service(host, port, name):
    w = WorldModel(scope=Scope.from_lines(["10.0.0.1/32"]))
    w.add_service(host, port, name=name)
    return w


def _load_yaml_techniques(path):
    with open(path, "r", encoding="utf-8") as fh:
        return [_technique_from_dict(e) for e in (yaml.safe_load(fh) or [])]


def test_end_to_end_vector_to_rendered_command(tmp_path):
    cat = _load_yaml_techniques("lab/operator-web-sqli.yaml")
    sqli = next(t for t in cat if "vector" in t.requires)
    w = _world_with_service("10.0.0.1", 80, "http")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "prod.php?id=1", param="id")
    task = next(t for t in plan_tasks(w, cat) if t["service"] == "http")
    rendered = _render_template(sqli.command_template, task["host"], task["port"],
                                context=task["context"])
    assert rendered == "sqlmap -u http://10.0.0.1:80/prod.php?id=1 -p id --batch"
