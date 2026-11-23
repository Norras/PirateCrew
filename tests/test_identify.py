import ssl

import pytest

import orchestrator as orch


@pytest.mark.parametrize("raw, name", [
    ("ssl|http", "https"), ("https", "https"), ("ssl/http", "https"), ("http", "http"),
    ("microsoft-ds", "smb"), ("ms-wbt-server", "rdp"), ("SSH", "ssh"), ("http-proxy", "http-proxy"),
    ("ssl", "ssl"), ("", ""), ("unknown", ""), ("tcpwrapped", ""), ("weird name!", "weird-name")])
def test_normalize_service_name(raw, name):
    assert orch.normalize_service_name(raw) == name


def test_nmap_sv_argv():
    assert orch.nmap_sv_argv(["10.0.0.5", "10.0.0.6"], [10428, 22]) == [
        "nmap", "-sV", "-Pn", "-n", "-p", "22,10428", "-oG", "-", "10.0.0.5", "10.0.0.6"]


SV_OUT = ("# Nmap 7.99 scan initiated Fri Nov 20 14:00:00 2026 as: nmap -sV ...\n"
          "Host: 10.0.0.5 ()\tStatus: Up\n"
          "Host: 10.0.0.5 ()\tPorts: 22/closed/tcp//ssh///, 10428/open/tcp//ssl|http//FortiGate SSL VPN/\n"
          "Host: 10.0.0.6 ()\tPorts: 10428/open/tcp//unknown///\n"
          "Host: 10.0.0.7 ()\tPorts: 80/open/tcp//http//nginx 1.25/\n"
          "# Nmap done at Fri Nov 20 14:01:00 2026 -- 3 IP addresses (3 hosts up) scanned in 60.0 seconds\n")


def test_parse_nmap_sv_keeps_wanted_open_pairs():
    got = orch.parse_nmap_sv(SV_OUT, {("10.0.0.5", 10428), ("10.0.0.5", 22), ("10.0.0.6", 10428)})
    assert got == {("10.0.0.5", 10428): ("ssl|http", "FortiGate SSL VPN"),
                   ("10.0.0.6", 10428): ("unknown", "")}      # 22 closed, 10.0.0.7 not asked


@pytest.mark.parametrize("out", ["Timeout exceeded (180s) for: nmap -sV", "(no output)", ""])
def test_parse_nmap_sv_unreadable(out):
    assert orch.parse_nmap_sv(out, {("10.0.0.5", 10428)}) is None


@pytest.mark.real_identify
def test_nmap_identify_runs_one_call_in_the_perimeter():
    seen = {}

    def _run(argv, timeout):
        seen.update(argv=argv, timeout=timeout)
        return SV_OUT
    got, skip = orch.nmap_identify([("10.0.0.5", 10428), ("10.0.0.6", 10428), ("2001:db8::1", 443)],
                                   run=_run, which=lambda b: "/usr/bin/nmap")
    assert skip is None and got[("10.0.0.5", 10428)] == ("ssl|http", "FortiGate SSL VPN")
    assert seen["argv"] == ["nmap", "-sV", "-Pn", "-n", "-p", "10428", "-oG", "-",
                            "10.0.0.5", "10.0.0.6"]
    assert seen["timeout"] == orch.NMAP_SV_TIMEOUT == 180


@pytest.mark.real_identify
@pytest.mark.parametrize("pairs, which, run, reason", [
    ([("2001:db8::1", 443)], "/usr/bin/nmap", None, "IPv4"),
    ([("10.0.0.5", 1)], None, None, "nmap not installed"),
    ([("10.0.0.5", 1)], "/usr/bin/nmap", "netns", "perimeter"),
    ([("10.0.0.5", 1)], "/usr/bin/nmap", "garbage", "unreadable")])
def test_nmap_identify_skips(pairs, which, run, reason):
    def _run(argv, timeout):
        if run == "netns":
            raise orch.offense.netns.NetnsError("namespace pc-offense missing")
        if run == "garbage":
            return "Timeout exceeded (180s) for: nmap -sV"
        raise AssertionError("nmap must not run")
    got, skip = orch.nmap_identify(pairs, run=_run, which=lambda b: which)
    assert got == {} and reason in skip


class _FakeRaw:
    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _FakeTls:
    def __init__(self, reply, sent):
        self._reply, self._sent = reply, sent

    def sendall(self, data):
        self._sent.append(data)

    def recv(self, n):
        return self._reply

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _fake_tls(monkeypatch, connect, handshake, reply):
    sent = []

    class _Ctx:
        def __init__(self, *a, **kw):
            pass

        def wrap_socket(self, sock, server_hostname=None):
            if handshake != "ok":
                raise ssl.SSLError("handshake failed")
            return _FakeTls(reply, sent)

    def _connect(addr, timeout=None):
        if connect != "ok":
            raise OSError("connection refused")
        return _FakeRaw()

    monkeypatch.setattr(orch.ssl, "SSLContext", _Ctx)
    monkeypatch.setattr(orch.socket, "create_connection", _connect)
    return sent


@pytest.mark.real_identify
@pytest.mark.parametrize("connect, handshake, reply, result", [
    ("ok", "ok", b"HTTP/1.1 200 OK\r\n\r\n", (True, True)),
    ("ok", "ok", b"\x00\x01binary", (True, False)),
    ("ok", "fail", None, (False, False)),
    ("fail", None, None, (False, False))])
def test_tls_http_probe(monkeypatch, connect, handshake, reply, result):
    sent = _fake_tls(monkeypatch, connect, handshake, reply)
    assert orch._tls_http_probe("10.0.0.5", 10428) == result
    if handshake == "ok":
        assert sent and sent[0].startswith(b"GET / HTTP/1.0")


def test_unit_tests_never_reach_the_real_tls_probe():
    assert orch._tls_http_probe("10.0.0.5", 10428) == (False, False)        # conftest stub
    assert orch.nmap_identify([("10.0.0.5", 10428)])[0] == {}


# --- identify_services -------------------------------------------------------

def _w(*services):
    from scope import Scope
    from state.world_model import WorldModel
    w = WorldModel(scope=Scope.from_lines(["10.0.0.0/24", "2001:db8::/64"]))
    for h, p, n in services:
        w.add_service(h, p, name=n)
    return w


def _must_not_tls(h, p):
    raise AssertionError("TLS probe must not run")


def _must_not_nmap(pairs, **kw):
    raise AssertionError("nmap must not run")


def test_tls_http_names_https_without_nmap():
    w = _w(("10.0.0.5", 10428, ""))
    got = orch.identify_services(w, tls_probe=lambda h, p: (True, True), nmap_id=_must_not_nmap)
    assert got == [("10.0.0.5", 10428, "https", "tls")]
    assert w.hosts["10.0.0.5"].services[0].name == "https"


def test_nmap_names_and_versions_the_rest():
    w = _w(("10.0.0.5", 10428, ""), ("10.0.0.5", 80, "http"))
    calls = []

    def _nmap(pairs, **kw):
        calls.append(list(pairs))
        return {("10.0.0.5", 10428): ("ssl|http", "FortiGate SSL VPN")}, None
    got = orch.identify_services(w, tls_probe=lambda h, p: (False, False), nmap_id=_nmap)
    assert calls == [[("10.0.0.5", 10428)]]                    # named services left alone
    assert got == [("10.0.0.5", 10428, "https", "nmap")]
    svc = w.hosts["10.0.0.5"].services[0]
    assert (svc.name, svc.version) == ("https", "FortiGate SSL VPN")


@pytest.mark.parametrize("tls, nmap_out, name, version_bits", [
    ((False, False), ({("10.0.0.5", 10428): ("unknown", "")}, None), "unknown-10428", ["tls: no", "nmap: unknown"]),
    ((True, False), ({}, None), "ssl", None),
    ((False, False), ({}, "nmap not installed"), "unknown-10428", ["tls: no", "skipped: nmap not installed"]),
    ((False, False), ({}, None), "unknown-10428", ["nmap: no answer"])])
def test_fallback_names(tls, nmap_out, name, version_bits):
    w = _w(("10.0.0.5", 10428, ""))
    got = orch.identify_services(w, tls_probe=lambda h, p: tls, nmap_id=lambda pairs, **kw: nmap_out)
    assert got == [("10.0.0.5", 10428, name, "fallback")]
    svc = w.hosts["10.0.0.5"].services[0]
    assert svc.name == name
    for bit in version_bits or []:
        assert bit in svc.version


def test_identification_runs_once_per_port():
    w = _w(("10.0.0.5", 10428, ""))
    orch.identify_services(w, tls_probe=lambda h, p: (False, False), nmap_id=lambda pairs, **kw: ({}, None))
    assert orch.identify_services(w, tls_probe=_must_not_tls, nmap_id=_must_not_nmap) == []


def test_ipv6_service_falls_back_without_error():
    w = _w(("2001:db8::5", 8443, ""))
    got = orch.identify_services(w, tls_probe=lambda h, p: (False, False),
                                 nmap_id=lambda pairs, **kw: ({}, "IPv6 only — the network perimeter is IPv4"))
    assert got == [("2001:db8::5", 8443, "unknown-8443", "fallback")]


def test_identification_is_announced_and_audited(capsys):
    import scope as scope_mod
    from pathlib import Path
    w = _w(("10.0.0.5", 10428, ""))
    orch.identify_services(w, tls_probe=lambda h, p: (False, False),
                           nmap_id=lambda pairs, **kw: ({}, "nmap not installed"))
    out = capsys.readouterr().out
    assert "Identifying 1 unnamed service(s)" in out
    assert "Service identification via nmap skipped: nmap not installed." in out
    audit = Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8")
    assert "IDENTIFY | 10.0.0.5:10428 → unknown-10428 (via fallback)" in audit
    assert "IDENTIFY_SKIP | nmap: nmap not installed" in audit


def test_nothing_to_identify_is_silent(capsys):
    assert orch.identify_services(_w(("10.0.0.5", 80, "http")), tls_probe=_must_not_tls,
                                  nmap_id=_must_not_nmap) == []
    assert capsys.readouterr().out == ""


# --- final-review fixes ------------------------------------------------------

def test_name_keyed_host_is_not_probed():
    w = _w()
    w.add_service("target.example", 10428, name="")
    w.hosts["target.example"].in_scope = True          # e.g. created by report_finding
    assert orch.identify_services(w, tls_probe=_must_not_tls, nmap_id=_must_not_nmap) == []
    assert not [e for e in w.evidence if e.get("kind") == "identify"]


def test_host_no_longer_in_the_scope_is_not_probed():
    from scope import Scope
    w = _w(("10.0.0.5", 10428, ""))
    w.scope = Scope.from_lines(["192.0.2.0/24"])       # scope re-applied; the flag is stale
    assert w.hosts["10.0.0.5"].in_scope
    assert orch.identify_services(w, tls_probe=_must_not_tls, nmap_id=_must_not_nmap) == []


def test_udp_service_is_not_probed():
    w = _w()
    w.add_service("10.0.0.5", 161, name="", proto="udp")
    assert orch.identify_services(w, tls_probe=_must_not_tls, nmap_id=_must_not_nmap) == []


def test_identification_is_capped_per_mission(capsys):
    import scope as scope_mod
    from pathlib import Path
    w = _w(*[("10.0.0.5", 10000 + i, "") for i in range(33)])
    probed = []

    def _tls(h, p):
        probed.append(p)
        return (False, False)
    got = orch.identify_services(w, tls_probe=_tls, nmap_id=lambda pairs, **kw: ({}, None))
    assert len(got) == orch._MAX_IDENTIFY_PORTS == 32
    assert probed.count(10032) == 0 and 10031 in probed        # world order decides who fits
    out = capsys.readouterr().out
    assert ("[MISSION] Identification cap (32) reached: 1 unnamed service(s) left "
            "unidentified: 10.0.0.5:10032") in out
    audit = Path(scope_mod.AUDIT_LOG).read_text(encoding="utf-8")
    assert "IDENTIFY_CAPPED | cap 32: 10.0.0.5:10032" in audit
    assert w.hosts["10.0.0.5"].services[-1].name == ""        # stays unnamed
    assert orch.identify_services(w, tls_probe=_must_not_tls, nmap_id=_must_not_nmap) == []
    assert capsys.readouterr().out == ""                       # announced once


@pytest.mark.real_identify
def test_nmap_identify_survives_an_os_error_at_launch():
    def _run(argv, timeout):
        raise OSError(7, "Argument list too long")
    got, skip = orch.nmap_identify([("10.0.0.5", 10428)], run=_run, which=lambda b: "/usr/bin/nmap")
    assert got == {} and "could not start" in skip


def test_nmap_version_is_bounded():
    w = _w(("10.0.0.5", 10428, ""))
    orch.identify_services(w, tls_probe=lambda h, p: (False, False),
                           nmap_id=lambda pairs, **kw: ({("10.0.0.5", 10428): ("http", "v" * 300)}, None))
    assert len(w.hosts["10.0.0.5"].services[0].version) == 160


def test_nmap_wait_is_announced_before_the_call(capsys):
    w = _w(("10.0.0.5", 10428, ""))

    def _nmap(pairs, **kw):
        assert "nmap service identification on 1 port(s) — up to 3 min." in capsys.readouterr().out
        return {}, None
    orch.identify_services(w, tls_probe=lambda h, p: (False, False), nmap_id=_nmap)


def test_nmap_wait_is_not_announced_when_tls_named_everything(capsys):
    w = _w(("10.0.0.5", 10428, ""))
    orch.identify_services(w, tls_probe=lambda h, p: (True, True), nmap_id=_must_not_nmap)
    assert "nmap service identification" not in capsys.readouterr().out
