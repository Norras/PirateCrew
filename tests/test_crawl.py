"""Crawler web en process : extraction de loci candidats, jamais hors hôte."""
from tools import registry
from tools.registry import _crawl_candidates, http_crawl


def test_crawl_candidates_extracts_query_param():
    html = '<a href="prod.php?id=1">x</a>'
    c = _crawl_candidates(html, "/")[0]
    assert {"kind": "url-param", "path": "prod.php?id=1", "param": "id", "method": "GET"} in c


def test_crawl_candidates_one_candidate_per_param_without_ampersand():
    c = _crawl_candidates('<a href="p.php?a=1&b=2">x</a>', "/")[0]
    assert {x["param"] for x in c} == {"a", "b"}
    assert all("&" not in x["path"] for x in c)


def test_crawl_candidates_extracts_form_field():
    html = '<form action="login" method="post"><input name="user"></form>'
    c = _crawl_candidates(html, "/")[0]
    assert any(x["kind"] == "form" and x["param"] == "user" and x["method"] == "POST" for x in c)


def test_crawl_candidates_ignores_offhost_and_anchors():
    html = '<a href="http://evil.com/x?p=1">e</a><a href="#top">a</a>'
    assert _crawl_candidates(html, "/")[0] == []


def test_crawl_candidates_ignores_parent_and_protocol_relative():
    html = '<a href="../x?p=1">e</a><a href="//evil.com/x?p=1">f</a><a href="mailto:a@b?s=1">m</a>'
    assert _crawl_candidates(html, "/")[0] == []


def test_http_crawl_stays_on_same_host(monkeypatch):
    asked = []

    class Fake:
        def invoke(self, args):
            asked.append(args["url"])
            return ('http://10.0.0.1/ → HTTP 200 OK\n'
                    '<a href="prod.php?id=1">p</a><a href="sub/">s</a>'
                    '<a href="http://evil.com/x?p=1">e</a><a href="//evil.com/y">f</a>')

    monkeypatch.setattr(registry, "http_get", Fake())
    out = http_crawl.invoke({"url": "http://10.0.0.1/", "max_pages": 5})
    assert asked and all(u.startswith("http://10.0.0.1/") for u in asked)
    assert "evil.com" not in out
    assert "prod.php?id=1" in out


def test_http_crawl_is_bounded(monkeypatch):
    calls = []

    class Fake:
        def invoke(self, args):
            calls.append(args["url"])
            n = len(calls)
            return f'x → HTTP 200 OK\n<a href="p{n}/">n</a><a href="q{n}/">m</a>'

    monkeypatch.setattr(registry, "http_get", Fake())
    http_crawl.invoke({"url": "http://10.0.0.1/", "max_pages": 3})
    assert len(calls) <= 3


def test_http_crawl_out_of_scope_never_raises(monkeypatch):
    from scope import ScopeError

    class Fake:
        def invoke(self, args):
            raise ScopeError("hors périmètre")

    monkeypatch.setattr(registry, "http_get", Fake())
    out = http_crawl.invoke({"url": "http://203.0.113.9/"})
    assert isinstance(out, str) and out


def test_crawl_candidates_returns_candidates_and_hrefs():
    cands, hrefs = _crawl_candidates('<a href="a.php?id=1">x</a><a href="b.php">y</a>', "/")
    assert [c["param"] for c in cands] == ["id"]
    assert hrefs == ["a.php?id=1", "b.php"]


def test_crawl_candidates_drops_dangerous_path():
    cands, _ = _crawl_candidates('<a href="a;b$(x).php?id=1">x</a>', "/")
    assert cands == []


def test_crawl_candidates_requotes_decoded_value():
    cands, _ = _crawl_candidates('<a href="p.php?q=a%26b%3Bc">x</a>', "/")
    assert cands and "&" not in cands[0]["path"] and ";" not in cands[0]["path"]
    assert cands[0]["path"] == "p.php?q=a%26b%3Bc"


def test_crawl_candidates_get_form_param_in_path():
    cands, _ = _crawl_candidates('<form action="s.php"><input name="q"></form>', "/")
    assert cands[0]["path"] == "s.php?q=1" and cands[0]["method"] == "GET"


def test_crawl_candidates_post_form_path_bare():
    cands, _ = _crawl_candidates('<form action="l.php" method="post"><input name="u"></form>', "/")
    assert cands[0]["path"] == "l.php" and cands[0]["method"] == "POST"


def test_http_crawl_parses_each_page_once(monkeypatch):
    n = []
    orig = registry._CrawlParser.feed
    monkeypatch.setattr(registry._CrawlParser, "feed",
                        lambda self, d: (n.append(1), orig(self, d))[1])

    class Fake:
        def invoke(self, args):
            return "http://10.0.0.1/ → HTTP 200\n<a href='x?i=1'>a</a>"

    monkeypatch.setattr(registry, "http_get", Fake())
    registry.http_crawl.invoke({"url": "http://10.0.0.1/", "max_pages": 1})
    assert len(n) == 1
