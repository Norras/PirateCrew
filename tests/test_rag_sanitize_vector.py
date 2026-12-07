from catalog import Technique
from offense.catalog_author import rag_candidates


def _tech(tid, service, requires=(), template="curl http://{target}:{port}/"):
    return Technique(id=tid, name=tid, domain="web", service=service,
                     requires=set(requires), tool="curl",
                     command_template=template, success_signal="",
                     provided_by="llm")


def _vector_tech(tid, service,
                 template="sqlmap -u http://{target}:{port}/{path} -p {param} --batch"):
    return Technique(id=tid, name=tid, domain="web", service=service, requires={"vector"},
                     tool="sqlmap", command_template=template, success_signal="",
                     provided_by="llm")


def test_vector_technique_with_placeholders_is_kept():
    t = _vector_tech("web.sqli", "http",
                     template="sqlmap -u http://{target}:{port}/{path} -p {param} --batch")
    assert rag_candidates([t]) != []


def test_vector_technique_with_literal_path_is_discarded():
    t = _vector_tech("web.sqli", "http",
                     template="sqlmap -u http://{target}:{port}/prod.php?id=1 -p id --batch")
    assert rag_candidates([t]) == []


def test_vector_technique_with_literal_param_is_discarded():
    t = _vector_tech("web.sqli", "http",
                     template="sqlmap -u http://{target}:{port}/{path} -p id --batch")
    assert rag_candidates([t]) == []


def test_vector_technique_with_path_suffix_is_discarded():
    t = _vector_tech("web.sqli", "http",
                     template="sqlmap -u http://{target}:{port}/{path}?id=1 -p {param} --batch")
    assert rag_candidates([t]) == []


def test_vector_marker_in_template_without_requires_is_checked():
    t = _tech("web.x", "http", requires=[],
              template="curl http://{target}:{port}/admin/{path}")
    assert rag_candidates([t]) == []


def test_non_vector_technique_unaffected():
    t = _tech("http.get", "http", requires=[], template="http_get http://{target}:{port}/")
    assert rag_candidates([t]) != []
