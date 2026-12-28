import time
from monitor import engine, mikrotik, store


def test_parse_rtt():
    assert mikrotik.parse_rtt("12ms") == 12.0
    assert mikrotik.parse_rtt("1ms518us") == 1.5
    assert mikrotik.parse_rtt("2s5ms") == 2005.0
    assert mikrotik.parse_rtt("") is None and mikrotik.parse_rtt(None) is None


class FakeTool:
    def __init__(self, rows): self.rows = rows
    def call(self, cmd, args):
        r = self.rows[args["address"]]
        if isinstance(r, Exception):
            raise r
        return r


class FakeApi:
    def __init__(self, rows): self.rows = rows
    def get_resource(self, p): return FakeTool(self.rows)


class Sess:
    def __init__(self, api): self.api = api
    def __enter__(self): return self.api
    def __exit__(self, *a): return False


def test_ping_from_router(monkeypatch):
    rows = {"8.8.8.8": [{"time": "10ms"}, {"time": "20ms"}, {}],
            "10.9.9.9": [{"status": "timeout"}],
            "10.8.8.8": Exception("Malformed sentence %s [b'!empty']")}
    monkeypatch.setattr(mikrotik, "session", lambda info, timeout=15: Sess(FakeApi(rows)))
    monkeypatch.setattr(mikrotik, "is_empty_reply", lambda e: "!empty" in str(e))
    out = mikrotik.ping_from_router({}, ["8.8.8.8", "10.9.9.9", "10.8.8.8"])
    assert out == {"8.8.8.8": 15.0, "10.9.9.9": None, "10.8.8.8": None}


def test_via_router_error_does_not_alert(monkeypatch):
    errs = {}
    store.STATE["routers"]["R1"] = {"ip": "1.1.1.1"}
    def boom(*a, **k): raise OSError("connection refused")
    monkeypatch.setattr(mikrotik, "ping_from_router", boom)
    h = {"id": "h1", "ip": "8.8.8.8", "via": "R1", "type": "icmp"}
    res = engine._check_via_routers([h], errs)
    assert res[("h1", "R1")] is engine.VIA_ERROR and "R1" in errs["R1"]
    store.STATE["routers"].pop("R1")


def test_via_success_mapping(monkeypatch):
    store.STATE["routers"]["R2"] = {"ip": "1.1.1.1"}
    monkeypatch.setattr(mikrotik, "ping_from_router", lambda info, ips: {"8.8.8.8": 12.5, "9.9.9.9": None})
    hs = [{"id": "a", "ip": "8.8.8.8", "via": "R2"}, {"id": "b", "ip": "9.9.9.9", "via": "R2"}]
    res = engine._check_via_routers(hs, {})
    assert res == {("a", "R2"): 12.5, ("b", "R2"): None}
    store.STATE["routers"].pop("R2")


def test_poll_hosts_router_down_keeps_state(monkeypatch):
    store.STATE["routers"]["R3"] = {"ip": "1.1.1.1"}
    store.STATE["hosts"][:] = [{"id": "hz", "name": "G", "ip": "8.8.8.8", "type": "icmp", "port": None, "via": "R3", "enabled": True}]
    monkeypatch.setattr(mikrotik, "ping_from_router", lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
    engine.host_state.pop("hz", None)
    engine.poll_hosts()
    v = [x for x in engine.hosts_view() if x["id"] == "hz"][0]
    assert v["status"] == "PENDING" and "R3" in v["error"]
    store.STATE["hosts"][:] = []
    store.STATE["routers"].pop("R3")


def test_multi_router_compare(monkeypatch):
    for n in ("A", "B"):
        store.STATE["routers"][n] = {"ip": "1.1.1.1"}
    store.STATE["hosts"][:] = [{"id": "hm", "name": "G", "ip": "8.8.8.8", "type": "icmp", "port": None, "vias": ["A", "B", ""], "enabled": True}]
    monkeypatch.setattr(mikrotik, "ping_from_router", lambda info, ips: {"8.8.8.8": 10.0 if info is store.STATE["routers"]["A"] else None})
    monkeypatch.setattr(engine, "icmp_ping", lambda ip, t: 30.0)
    engine.host_state.pop("hm", None)
    engine.poll_hosts()
    v = [x for x in engine.hosts_view() if x["id"] == "hm"][0]
    by = {x["src"]: x for x in v["sources"]}
    assert by["A"]["latency"] == 10.0 and by["B"]["status"] == "OFFLINE" and by[""]["latency"] == 30.0
    assert v["status"] == "ONLINE" and v["latency"] == 10.0
    store.STATE["hosts"][:] = []
    for n in ("A", "B"):
        store.STATE["routers"].pop(n)


def test_legacy_via_still_works():
    assert engine.host_sources({"type": "icmp", "via": "R"}) == ["R"]
    assert engine.host_sources({"type": "icmp"}) == [""]
    assert engine.host_sources({"type": "tcp", "vias": ["R"]}) == [""]


def test_router_telegram_permission(monkeypatch):
    from monitor import alerts
    sent = []
    mgr = alerts.AlertManager()
    monkeypatch.setattr(mgr.q, "put_nowait", lambda item: sent.append(item))
    store.STATE["telegram"].update(enabled=True, token="t", chat_id="-100111", chat_id_network="-100222")
    store.STATE["routers"]["On"] = {"ip": "1.1.1.1"}
    store.STATE["routers"]["Off"] = {"ip": "2.2.2.2", "tg_alerts": False}
    store.STATE["routers"]["Own"] = {"ip": "3.3.3.3", "tg_chat_id": "-100999"}
    mgr.emit("pppoe", "t", {"Router": "On", "User": "a"})
    mgr.emit("pppoe", "t", {"Router": "Off", "User": "b"})
    mgr.emit("iface", "t", {"Router": "Own", "Interface": "x"})
    mgr.emit("iface", "t", {"Router": "Gone", "Interface": "x"})
    assert [c for _, _, c in sent] == ["-100111", "-100999", "-100222"]
    for n in ("On", "Off", "Own"):
        store.STATE["routers"].pop(n)
    store.STATE["telegram"].update(enabled=False)
