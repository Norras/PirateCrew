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


def test_lab_web_recon_reference_loads_renders_and_passes_guardrails():
    # C2b: the versioned reference copy loads as 6 operator https techniques, each renders with
    # only {target}/{port} and clears the guardrails offline; the long tools carry a deadline with
    # margin below their internal -maxtime, and the known environment fixes are in place.
    from offense.guardrails import evaluate
    from scope import Scope, set_active_scope
    set_active_scope(Scope.from_lines(["192.0.2.0/24"]))      # lab target in scope for the backstop
    cat = _load_yaml_techniques("lab/operator-web-recon.yaml")
    assert len(cat) == 6
    assert all(t.service == "https" and t.provided_by == "operator" for t in cat)
    for t in cat:
        rendered = _render_template(t.command_template, "192.0.2.2", 443)
        assert evaluate(rendered) is None, f"{t.id} blocked: {evaluate(rendered)}"
    byid = {t.id: t for t in cat}
    assert byid["web.content_ffuf"].timeout_s == 300
    assert "-noninteractive" in byid["web.content_ffuf"].command_template
    assert "-maxtime 240" in byid["web.content_ffuf"].command_template     # margin below timeout_s
    assert byid["web.scan_nikto"].timeout_s == 300
    assert "-nointeractive" in byid["web.scan_nikto"].command_template
    assert "/home/kali/.local/nuclei-templates" in byid["web.vuln_nuclei"].command_template
    assert "/root/.local" not in byid["web.vuln_nuclei"].command_template  # not the root-only dir
    assert "-nc" in byid["web.vuln_nuclei"].command_template               # A2: output without color codes
    assert byid["web.vuln_nuclei"].success_signal == "] ["                 # A2: a result line (many bracket
    #                        groups), not a one-group tool banner ([FTL]/[INF]/[WRN]) from a run that did nothing


def test_end_to_end_vector_to_rendered_command(tmp_path):
    cat = _load_yaml_techniques("lab/operator-web-sqli.yaml")
    sqli = next(t for t in cat if "vector" in t.requires)
    w = _world_with_service("10.0.0.1", 80, "http")
    w.add_vector("10.0.0.1", 80, "http", "url-param", "prod.php?id=1", param="id")
    task = next(t for t in plan_tasks(w, cat) if t["service"] == "http")
    rendered = _render_template(sqli.command_template, task["host"], task["port"],
                                context=task["context"])
    assert rendered == "sqlmap -u http://10.0.0.1:80/prod.php?id=1 -p id --batch"
