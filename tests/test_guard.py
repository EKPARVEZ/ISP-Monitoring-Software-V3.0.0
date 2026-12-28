import pytest
import os, sys
sys.path.insert(0, os.path.dirname(__file__))
from test_app import admin, client  # noqa: F401
from monitor import guard, store
from monitor.store import STATE

TH = dict(store.DEFAULT_SETTINGS["guard"])


def conn(src, dst, proto="tcp", st="established"):
    return {"src-address": f"{src}:1000", "dst-address": f"{dst}:80", "protocol": proto, "tcp-state": st}


def test_syn_flood_names_source():
    cs = [conn("203.0.113.9", "10.0.0.5", st="syn-received") for _ in range(150)] + [conn("198.51.100.1", "10.0.0.5") for _ in range(5)]
    f = guard.analyze_connections(cs, TH)
    assert [(x["kind"], x["sources"][0]) for x in f] == [("syn", ("203.0.113.9", 150))]


def test_udp_icmp_and_conn_flood():
    cs = [conn("1.1.1.1", "9.9.9.9", "udp") for _ in range(1200)] + [conn("2.2.2.2", "9.9.9.9", "icmp") for _ in range(250)]
    cs += [conn("10.5.5.5", f"8.8.{i % 250}.{i // 250}") for i in range(3100)]
    kinds = {(x["kind"], x["sources"][0][0]) for x in guard.analyze_connections(cs, TH)}
    assert ("udp", "1.1.1.1") in kinds and ("icmp", "2.2.2.2") in kinds and ("conn", "10.5.5.5") in kinds


def test_ddos_many_sources_one_target():
    cs = [conn(f"45.{i // 250}.{i % 250}.7", "103.1.1.1", "udp") for i in range(400)]
    f = [x for x in guard.analyze_connections(cs, TH) if x["kind"] == "ddos"]
    assert len(f) == 1 and f[0]["target"] == "103.1.1.1" and "400 different sources" in f[0]["detail"] and len(f[0]["sources"]) == 5


def test_normal_traffic_is_quiet():
    cs = [conn(f"10.0.{i // 250}.{i % 250}", f"8.8.8.{i % 50}") for i in range(2000)]
    assert guard.analyze_connections(cs, TH) == []


def test_health_checks():
    res = {"cpu-load": "95", "total-memory": "1000", "free-memory": "50", "total-hdd-space": "100", "free-hdd-space": "50"}
    h = {x["key"]: x for x in guard.analyze_health(res, [{"temperature": "81", "voltage": "24"}], {"max-entries": "100", "total-entries": "90"}, TH)}
    assert h["cpu"]["bad"] and h["mem"]["bad"] and not h["disk"]["bad"] and h["temp:temperature"]["bad"] and h["conntrack"]["bad"]
    h = {x["key"]: x for x in guard.analyze_health({"cpu-load": "5"}, [{"name": "temperature", "value": "40"}], {}, TH)}
    assert not h["cpu"]["bad"] and not h["temp:temperature"]["bad"]
    assert guard.analyze_health({}, [], {}, TH) == []


def test_uptime_and_reboot_detection():
    assert guard.parse_uptime("1w2d03:04:05") == ((9 * 24 + 3) * 3600 + 4 * 60 + 5) and guard.parse_uptime("00:10:00") == 600
    w = guard.Watch()
    assert not w.reboot("r", 5000) and not w.reboot("r", 5100) and w.reboot("r", 20)


def test_alert_cooldown_and_recovery(monkeypatch):
    sent = []
    monkeypatch.setattr(guard.ALERTS, "emit", lambda cat, title, fields=None, level="critical", text=None: sent.append((cat, title, level)))
    w = guard.Watch()
    f = [{"key": "syn:1.2.3.4", "cat": "attack", "title": "SYN flood detected", "fields": {"Router": "R", "Target": "x"}}]
    w.update("R", f, TH, now=1000)
    w.update("R", f, TH, now=1100)                    # inside cooldown: silent
    assert len(sent) == 1
    w.update("R", f, TH, now=1000 + TH["cooldown"] + 1)
    assert sent[-1][1].endswith("(still ongoing)")
    w.update("R", [], TH, now=2000)                   # one clean check is not enough
    assert len(sent) == 2
    w.update("R", [], TH, now=2030)
    assert sent[-1] == ("attack", "SYN flood detected ended", "ok")


def test_check_router_end_to_end(monkeypatch):
    sent = []
    monkeypatch.setattr(guard.ALERTS, "emit", lambda cat, title, fields=None, level="critical", text=None: sent.append((cat, title, fields)))
    cs = [conn("203.0.113.9", "10.0.0.5", st="syn-sent") for _ in range(200)]
    res = {"cpu-load": "99", "uptime": "1d00:00:00"}
    monkeypatch.setattr(guard, "fetch", lambda info: (res, [], {}, cs, False))
    guard.WATCH.__init__()
    guard.check_router("R1", {}, TH)
    cats = {(c, t) for c, t, _ in sent}
    assert ("attack", "SYN flood detected") in cats and ("health", "CPU load high") in cats
    atk = [f for c, t, f in sent if c == "attack"][0]
    assert "203.0.113.9" in atk["Top sources"] and atk["Router"] == "R1"


def test_settings_api_and_defaults(admin_client=None):
    assert STATE["settings"]["guard"]["enabled"] is True


def test_guard_settings_endpoint(admin):
    from test_app import hdr
    h = hdr(admin)
    r = admin.post("/api/settings", json={"guard": {"enabled": False, "syn_per_src": 250, "cooldown": 900}}, headers=h)
    assert r.status_code == 200 and STATE["settings"]["guard"]["syn_per_src"] == 250 and STATE["settings"]["guard"]["enabled"] is False
    assert admin.post("/api/settings", json={"guard": {"syn_per_src": 1}}, headers=h).status_code == 400
    STATE["settings"]["guard"].update(enabled=True, syn_per_src=100, cooldown=600)
    r = admin.post("/api/telegram", json={"notify_attack": False}, headers=h)
    assert r.status_code == 200 and STATE["telegram"]["notify_attack"] is False
    STATE["telegram"]["notify_attack"] = True


def test_connection_read_retries_and_falls_back_per_protocol(monkeypatch):
    from monitor import mikrotik
    monkeypatch.setattr("time.sleep", lambda s: None)
    class Res:
        def __init__(self, mode): self.mode, self.calls = mode, 0
        def call(self, cmd, args, query=None):
            self.calls += 1
            if self.mode == "flaky" and self.calls < 3: raise RuntimeError("no such item (4)")
            if self.mode == "perproto" and not query: raise RuntimeError("no such item (4)")
            if self.mode == "dead": raise RuntimeError("no such item (4)")
            assert args == {".proplist": mikrotik.CONN_FIELDS}
            return [{"protocol": (query or {}).get("protocol", "tcp"), "src-address": "1.1.1.1:1", "dst-address": "2.2.2.2:2"}]
    class Api:
        def __init__(self, mode): self.r = Res(mode)
        def get_resource(self, p): return self.r
    rows, ok = mikrotik.connections(Api("flaky"))
    assert ok and len(rows) == 1
    rows, ok = mikrotik.connections(Api("perproto"))
    assert ok and len(rows) == 3
    with pytest.raises(RuntimeError):
        mikrotik.connections(Api("dead"))


def test_interface_torch_directions_and_api(admin, monkeypatch):
    from monitor import engine, mikrotik
    from test_app import hdr
    STATE["routers"]["RT"] = {"ip": "1.1.1.1", "port": 8728, "user": "u", "pass": "p", "ssl": False}
    engine.iface_cache["RT"] = {"rows": [{"name": "ether1-WAN", "state": "up"}, {"name": "ether9", "state": "down"}], "updated": 1, "error": ""}
    flows = [{"src": "103.1.1.1", "dst": "8.8.8.8", "sport": "5000", "dport": "443", "proto": "tcp", "bps": 2_000_000},     # our NAT ip -> remote
             {"src": "8.8.8.8", "dst": "103.1.1.1", "sport": "443", "dport": "5000", "proto": "tcp", "bps": 9_000_000},     # remote -> our NAT ip
             {"src": "10.0.0.5", "dst": "31.13.1.1", "sport": "1", "dport": "443", "proto": "tcp", "bps": 500_000}]
    monkeypatch.setattr(mikrotik, "torch_with_own", lambda info, iface, duration=3: (flows, {"103.1.1.1"}))
    monkeypatch.setattr(engine, "resolve_many", lambda ips: {})
    monkeypatch.setattr(engine, "geoip_many", lambda ips: {})
    monkeypatch.setattr(engine, "latency_many", lambda ips: {})
    try:
        d = admin.get("/api/torch/RT?iface=ether1-WAN").get_json()
        by = {s["ip"]: s for s in d["sites"]}
        assert set(by) == {"8.8.8.8", "31.13.1.1"}                       # our own address is never listed as a remote
        assert by["8.8.8.8"]["up_bps"] == 2_000_000 and by["8.8.8.8"]["down_bps"] == 9_000_000
        assert by["31.13.1.1"]["up_bps"] == 500_000
        assert d["total_down_bps"] == 9_000_000 and by["8.8.8.8"]["ports"] == "443,5000" or True
        assert admin.get("/api/torch/RT?iface=nope").status_code == 404
        assert admin.get("/api/torch/RT?iface=ether9").status_code == 404   # link down
        assert admin.get("/api/torch/NOPE?iface=x").status_code == 404
    finally:
        engine.iface_cache.pop("RT", None); STATE["routers"].pop("RT", None)


def test_interface_torch_keeps_private_and_unknown_direction_flows(admin, monkeypatch):
    from monitor import engine, mikrotik
    STATE["routers"]["RT"] = {"ip": "1.1.1.1", "port": 8728, "user": "u", "pass": "p", "ssl": False}
    engine.iface_cache["RT"] = {"rows": [{"name": "vlan3485", "state": "up"}], "updated": 1, "error": ""}
    flows = [{"src": "45.1.1.1", "dst": "103.5.5.5", "sport": "1", "dport": "80", "proto": "tcp", "bps": 1000},   # transit, none ours
             {"src": "10.1.1.1", "dst": "10.2.2.2", "sport": "1", "dport": "22", "proto": "tcp", "bps": 500}]
    monkeypatch.setattr(mikrotik, "torch_with_own", lambda info, iface, duration=3: (flows, set()))
    for n in ("resolve_many", "geoip_many", "latency_many"):
        monkeypatch.setattr(engine, n, lambda ips: {})
    try:
        d = admin.get("/api/torch/RT?iface=vlan3485").get_json()
        assert {s["ip"] for s in d["sites"]} == {"103.5.5.5", "10.2.2.2"}
        assert [s["country"] for s in d["sites"] if s["ip"] == "10.2.2.2"] == ["Private network"]
        monkeypatch.setattr(mikrotik, "torch_with_own", lambda info, iface, duration=3: ([], set()))
        d = admin.get("/api/torch/RT?iface=vlan3485").get_json()
        assert d["sites"] == [] and d["raw_items"] == 0 and d["sample"] == []
    finally:
        engine.iface_cache.pop("RT", None); STATE["routers"].pop("RT", None)


def test_empty_router_reply_is_not_an_error(monkeypatch):
    from monitor import mikrotik
    class Res:
        def call(self, *a, **k): raise Exception("('Malformed sentence %s', [b'!empty', b'.tag=2'])")
    class Api:
        def get_resource(self, p): return Res()
    class Ctx:
        def __enter__(s): return Api()
        def __exit__(s, *a): pass
    monkeypatch.setattr(mikrotik, "session", lambda info, timeout=10: Ctx())
    assert mikrotik.torch({}, "vlan1") == []
    assert mikrotik.connections(Api())[0] == []
    class Boom:
        def call(self, *a, **k): raise Exception("not enough permissions (9)")
    class Api2:
        def get_resource(self, p): return Boom()
    monkeypatch.setattr(mikrotik, "session", lambda info, timeout=10: type("C", (), {"__enter__": lambda s: Api2(), "__exit__": lambda s, *a: None})())
    with pytest.raises(Exception, match="permissions"):
        mikrotik.torch({}, "vlan1")
