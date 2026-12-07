import socket
import struct

import pytest

import orchestrator as orch


def _payload(port):
    return dict(orch.UDP_DISCOVERY_PROBES)[port]


def test_discovery_tcp_ports_cover_the_old_sweep():
    assert len(orch.DISCOVERY_TCP_PORTS) == 30
    assert {22, 53, 80, 88, 135, 139, 443, 445, 3389, 5985, 8080} <= set(orch.DISCOVERY_TCP_PORTS)


def test_udp_probe_ports():
    assert [p for p, _ in orch.UDP_DISCOVERY_PROBES] == [500, 4500, 53, 123, 161, 137]


def test_ike_probe_is_an_ikev2_sa_init():
    p = _payload(500)
    assert p[8:16] == b"\x00" * 8 and p[:8] != b"\x00" * 8      # SPIi set, SPIr zero
    assert (p[16], p[17], p[18]) == (33, 0x20, 34)              # next=SA, v2.0, IKE_SA_INIT
    assert struct.unpack("!I", p[24:28])[0] == len(p)
    nxt, off, chain = p[16], 28, []
    while nxt:
        chain.append(nxt)
        nxt, plen = p[off], struct.unpack("!H", p[off + 2:off + 4])[0]
        off += plen
    assert chain == [33, 34, 40] and off == len(p)              # SA, KE, Nonce


def test_ike_natt_probe_has_the_non_esp_marker():
    assert _payload(4500) == b"\x00\x00\x00\x00" + _payload(500)


def test_dns_probe_is_a_root_ns_query():
    p = _payload(53)
    assert p[4:6] == b"\x00\x01" and p[12:] == b"\x00\x00\x02\x00\x01"


def test_ntp_probe_is_a_client_request():
    p = _payload(123)
    assert len(p) == 48 and p[0] == 0x1B


def test_snmp_probe_is_a_v2c_public_get_of_sysdescr():
    p = _payload(161)
    assert p[0] == 0x30 and p[1] == len(p) - 2
    assert b"\x02\x01\x01" in p and b"\x04\x06public" in p
    assert b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00" in p


def test_netbios_probe_is_a_wildcard_nbstat():
    p = _payload(137)
    assert len(p) == 50 and p[12] == 0x20 and p[13:45] == b"CK" + b"A" * 30
    assert p[-4:] == b"\x00\x21\x00\x01"


class _FakeSock:
    """Socket double: records calls, never touches the network."""

    def __init__(self, outcome, log):
        self.outcome, self.log = outcome, log

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, t):
        pass

    def connect(self, addr):
        self.log.append(("connect", addr))

    def send(self, data):
        self.log.append(("send", data))
        return len(data)

    def recv(self, n):
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome

    def close(self):
        pass


def _fake_socket(monkeypatch, outcome):
    log, made = [], []

    def factory(family=-1, type=-1, proto=-1):
        made.append((family, type, proto))
        return _FakeSock(outcome, log)

    monkeypatch.setattr(orch.socket, "socket", factory)
    return log, made


@pytest.mark.parametrize("outcome, alive", [
    (b"reply", True), (ConnectionRefusedError(), True),
    (socket.timeout(), False), (OSError(113, "No route to host"), False)])
def test_udp_answers(monkeypatch, outcome, alive):
    log, made = _fake_socket(monkeypatch, outcome)
    assert orch._udp_answers("10.0.0.1", 161, b"q") is alive
    assert ("connect", ("10.0.0.1", 161)) in log and ("send", b"q") in log
    assert made[0][:2] == (socket.AF_INET, socket.SOCK_DGRAM)


@pytest.mark.parametrize("outcome, alive", [
    (b"\x00\x00" + b"\x00" * 6, True),          # echo reply
    (b"\x08\x00" + b"\x00" * 6, False),         # not a reply
    (socket.timeout(), False)])
def test_icmp_answers(monkeypatch, outcome, alive):
    log, made = _fake_socket(monkeypatch, outcome)
    assert orch._icmp_answers("10.0.0.1") is alive
    assert made[0] == (socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    assert any(k == "send" and d[0] == 8 for k, d in log)       # echo request


def test_icmp_answers_ipv6_uses_icmpv6(monkeypatch):
    log, made = _fake_socket(monkeypatch, b"\x81\x00" + b"\x00" * 6)
    assert orch._icmp_answers("2001:db8::1") is True
    assert made[0] == (socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_ICMPV6)
    assert any(k == "send" and d[0] == 128 for k, d in log)


def test_icmp_available_false_when_the_socket_is_refused(monkeypatch):
    def _refuse(*a, **k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(orch.socket, "socket", _refuse)
    assert orch._icmp_available() is False


def test_probe_live_hosts_any_technique_makes_a_host_alive():
    found = orch.probe_live_hosts(
        ["10.0.0.4", "10.0.0.3", "10.0.0.2", "10.0.0.1"], [22, 80],
        tcp=lambda h, p: (h, p) == ("10.0.0.1", 22),
        udp=lambda h, p, d: (h, p) == ("10.0.0.2", 500),
        icmp=lambda h: h == "10.0.0.3")
    assert list(found) == ["10.0.0.3", "10.0.0.2", "10.0.0.1"]
    assert found == {"10.0.0.3": "icmp", "10.0.0.2": "udp/500", "10.0.0.1": "tcp/22"}


def test_probe_live_hosts_sends_every_probe_to_a_silent_host():
    calls = []
    found = orch.probe_live_hosts(
        ["10.0.0.9"], [22, 80, 443],
        tcp=lambda h, p: calls.append(("tcp", p)) or False,
        udp=lambda h, p, d: calls.append(("udp", p)) or False,
        icmp=lambda h: calls.append(("icmp", 0)) or False)
    assert found == {}
    assert sorted(calls) == sorted([("icmp", 0), ("tcp", 22), ("tcp", 80), ("tcp", 443)]
                                   + [("udp", p) for p, _ in orch.UDP_DISCOVERY_PROBES])


def test_probe_live_hosts_hands_each_udp_payload():
    seen = {}
    orch.probe_live_hosts(["10.0.0.9"], [], tcp=lambda h, p: False,
                          udp=lambda h, p, d: seen.update({p: d}) or False, icmp=None)
    assert seen == dict(orch.UDP_DISCOVERY_PROBES)


def test_probe_live_hosts_without_icmp_or_hosts():
    assert orch.probe_live_hosts(["10.0.0.9"], [22], lambda h, p: False,
                                 lambda h, p, d: False, icmp=None) == {}
    assert orch.probe_live_hosts([], [22], lambda h, p: True, lambda h, p, d: True) == {}


@pytest.mark.parametrize("soft, workers", [(1024, 512), (256, 128), (40, 20), (-1, 512)])
def test_discovery_workers_follow_the_fd_limit(monkeypatch, soft, workers):
    monkeypatch.setattr(orch.resource, "getrlimit", lambda r: (soft, 4096))
    assert orch._discovery_workers() == workers


GREP_UP = ("# Nmap 7.99 scan initiated Fri Nov 20 12:00:00 2026 as: nmap -sn ...\n"
           "Host: 10.0.0.5 ()\tStatus: Up\n"
           "Host: 10.9.9.9 ()\tStatus: Up\n"
           "# Nmap done at Fri Nov 20 12:00:01 2026 -- 2 IP addresses (2 hosts up) scanned in 1.02 seconds\n")
GREP_NONE_UP = ("# Nmap 7.99 scan initiated Fri Nov 20 12:00:00 2026 as: nmap -sn ...\n"
                "# Nmap done at Fri Nov 20 12:00:02 2026 -- 2 IP addresses (0 hosts up) scanned in 2.10 seconds\n")
_NMAP = lambda b: "/usr/bin/nmap"  # noqa: E731


def _must_not_run(argv, timeout):
    raise AssertionError("nmap must not run")


def test_nmap_discovery_argv():
    assert orch.nmap_discovery_argv(["10.0.0.5", "10.0.0.6"], [22, 80]) == [
        "nmap", "-sn", "-n", "--privileged", "-T4", "--max-retries", "1",
        "-PE", "-PP", "-PM", "-PS22,80", "-PA80,443", "-PU500,4500,53,123,161,137",
        "-PY80", "-PO1,2,4,47,50", "-oG", "-", "10.0.0.5", "10.0.0.6"]


def test_parse_nmap_up_keeps_only_candidates():
    assert orch.parse_nmap_up(GREP_UP, ["10.0.0.5", "10.0.0.6"]) == {"10.0.0.5"}


def test_parse_nmap_up_all_down_is_readable():
    assert orch.parse_nmap_up(GREP_NONE_UP, ["10.0.0.5"]) == set()


@pytest.mark.parametrize("out", ["Timeout exceeded (180s) for: nmap -sn", "(no output)", ""])
def test_parse_nmap_up_unreadable(out):
    assert orch.parse_nmap_up(out, ["10.0.0.5"]) is None


def test_nmap_discover_runs_in_the_perimeter_on_ipv4_only():
    seen = {}

    def _run(argv, timeout):
        seen.update(argv=argv, timeout=timeout)
        return GREP_UP
    assert orch.nmap_discover(["10.0.0.5", "2001:db8::5"], [22], run=_run, which=_NMAP) \
        == ({"10.0.0.5"}, None)
    assert seen["argv"][-1] == "10.0.0.5" and "2001:db8::5" not in seen["argv"]
    assert seen["timeout"] == orch.NMAP_DISCOVERY_TIMEOUT == 180


def test_nmap_discover_default_run_is_the_perimeter(monkeypatch):
    monkeypatch.setattr(orch.offense.netns, "run_isolated", lambda argv, timeout: GREP_UP)
    assert orch.nmap_discover(["10.0.0.5"], [22], which=_NMAP) == ({"10.0.0.5"}, None)


def test_nmap_discover_skips_without_nmap():
    up, skip = orch.nmap_discover(["10.0.0.5"], [22], run=_must_not_run, which=lambda b: None)
    assert up == set() and "nmap not installed" in skip


def test_nmap_discover_skips_without_the_perimeter():
    def _run(argv, timeout):
        raise orch.offense.netns.NetnsError("namespace pc-offense missing")
    up, skip = orch.nmap_discover(["10.0.0.5"], [22], run=_run, which=_NMAP)
    assert up == set() and "perimeter" in skip and "pc-offense missing" in skip


def test_nmap_discover_skips_ipv6_only():
    up, skip = orch.nmap_discover(["2001:db8::5"], [22], run=_must_not_run, which=_NMAP)
    assert up == set() and "IPv4" in skip


def test_nmap_discover_reports_missing_raw_sockets():
    out = "Couldn't open a raw socket. Error: Operation not permitted (1)\nQUITTING!"
    up, skip = orch.nmap_discover(["10.0.0.5"], [22], run=lambda a, timeout: out, which=_NMAP)
    assert up == set() and "raw" in skip


def test_nmap_discover_unreadable_output_is_a_skip():
    up, skip = orch.nmap_discover(["10.0.0.5"], [22], which=_NMAP,
                                  run=lambda a, timeout: "Timeout exceeded (180s) for: nmap -sn")
    assert up == set() and "unreadable" in skip


def test_nmap_discover_timeout_is_a_skip_not_a_crash():
    # C1: run_isolated now raises CommandTimeout (NOT a NetnsError) on a deadline kill. The
    # discovery pass must stay a skip and let the mission continue, never let the exception
    # escape node_recon and abort the whole mission.
    def _run(argv, timeout):
        raise orch.offense.netns.CommandTimeout("partial")
    up, skip = orch.nmap_discover(["10.0.0.5"], [22], run=_run, which=_NMAP)
    assert up == set() and skip and "time" in skip.lower()


@pytest.mark.real_identify
def test_nmap_identify_timeout_is_a_skip_not_a_crash():
    # C1: same for the `-sV` identification pass (called from identify_services): a deadline
    # kill is a skip, not a crash. real_identify: the conftest stub is bypassed.
    def _run(argv, timeout):
        raise orch.offense.netns.CommandTimeout("partial")
    found, skip = orch.nmap_identify([("10.0.0.5", 22)], run=_run, which=_NMAP)
    assert found == {} and skip and "time" in skip.lower()


def test_nmap_discover_not_runnable_is_a_skip_not_a_crash():
    # C6/C9: run_isolated also raises CommandNotRunnable (binary not runnable, exit 126/127) and
    # CommandFailed (early signal kill) — new siblings of CommandTimeout. nmap_discover must catch
    # the shared base so neither escapes node_recon to abort the mission (same contract as C1).
    def _run(argv, timeout):
        raise orch.offense.netns.CommandNotRunnable("binary not runnable")
    up, skip = orch.nmap_discover(["10.0.0.5"], [22], run=_run, which=_NMAP)
    assert up == set() and skip


@pytest.mark.real_identify
def test_nmap_identify_not_runnable_is_a_skip_not_a_crash():
    # C6/C9: same for the `-sV` identification pass.
    def _run(argv, timeout):
        raise orch.offense.netns.CommandNotRunnable("binary not runnable")
    found, skip = orch.nmap_identify([("10.0.0.5", 22)], run=_run, which=_NMAP)
    assert found == {} and skip
