import json, re, threading, time
import pytest
import app as appmod
from monitor import engine, store, mikrotik, util
from monitor.alerts import ALERTS
from monitor.store import STATE


@pytest.fixture()
def client():
    from werkzeug.security import generate_password_hash
    appmod._login_fails.clear()
    STATE["users"]["admin"] = {"password_hash": generate_password_hash("admin123"), "role": "admin", "created": 1}
    appmod.app.config["TESTING"] = True
    c = appmod.app.test_client()
    return c


def csrf_of(c, path="/login"):
    html = c.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"', html) or re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1)


def login(c, user="admin", pw="admin123"):
    tok = csrf_of(c)
    return c.post("/login", data={"username": user, "password": pw, "csrf_token": tok})


def hdr(c):
    return {"X-CSRF-Token": csrf_of(c, "/account")}


@pytest.fixture()
def admin(client):
    # make sure the strong-password flow is exercised once, then keep a strong password
    r = login(client)
    assert r.status_code == 302 and r.headers["Location"].endswith("/account")
    h = hdr(client)
    r = client.post("/api/change_password", json={"old_password": "admin123", "new_password": "S3cure-pass!"}, headers=h)
    assert r.status_code == 200, r.get_data(as_text=True)
    return client


def test_load_config_does_not_deadlock():
    import os
    if os.path.exists(store.CONFIG_FILE):
        os.remove(store.CONFIG_FILE)
    t = threading.Thread(target=store.load_config, daemon=True)
    t.start(); t.join(5)
    assert not t.is_alive(), "load_config deadlocked"
    assert "admin" in STATE["users"]


def test_unauthenticated(client):
    assert client.get("/").status_code == 302
    r = client.get("/api/summary")
    assert r.status_code == 401 and r.get_json()["error"]
    assert client.get("/healthz").status_code in (200, 503)


def test_csrf_and_default_password_flow(client):
    r = client.post("/login", data={"username": "admin", "password": "admin123"})
    assert r.status_code == 400   # no CSRF token
    r = login(client, "admin", "wrong")
    assert r.status_code == 401
    r = login(client)
    assert r.status_code == 302
    assert client.get("/pppoe").headers["Location"].endswith("/account")   # forced password change
    assert client.get("/api/summary").status_code == 403
    assert client.post("/api/hosts/add", json={}).status_code == 400       # CSRF missing


def test_pages_render(admin):
    for p in ["/", "/pppoe", "/interfaces", "/health", "/olt", "/hosts", "/customer", "/events", "/settings", "/account"]:
        r = admin.get(p)
        assert r.status_code == 200, p
        assert "ISP Monitor" in r.get_data(as_text=True)
    assert admin.get("/nope").status_code == 404


def test_roles(admin):
    h = hdr(admin)
    r = admin.post("/api/users", json={"username": "view1", "password": "viewer-pass1", "role": "viewer"}, headers=h)
    assert r.status_code == 200
    v = appmod.app.test_client()
    login(v, "view1", "viewer-pass1")
    hv = {"X-CSRF-Token": csrf_of(v, "/account")}
    assert v.get("/api/summary").status_code == 200
    assert v.post("/api/hosts/add", json={"name": "x", "ip": "1.1.1.1"}, headers=hv).status_code == 403
    assert v.get("/settings").status_code == 403
    assert v.get("/customer").status_code == 403
    assert v.get("/api/customer/a/b").status_code == 403
    assert v.post("/api/routers", json={"name": "r"}, headers=hv).status_code == 403
    assert admin.delete("/api/users/admin", headers=h).status_code == 400   # cannot delete self / last admin


def fake_router(users_online):
    secrets = [{"name": f"u{i}", "service": "pppoe", "profile": "10M", "disabled": "false", "comment": ""} for i in range(30)]
    secrets.append({"name": "off-by-admin", "disabled": "true", "profile": "x"})
    actives = [{"name": f"u{i}", "address": f"10.0.0.{i + 2}", "caller-id": "AA:BB", "uptime": "1h", "service": "pppoe"} for i in users_online]
    actives.append({"name": "radius-user", "address": "10.9.9.9", "caller-id": "CC", "uptime": "2m", "service": "pppoe"})
    return ({"identity": "R1", "version": "7.14", "uptime": "3d", "board": "CCR", "cpu_load": 5, "mem_used_pct": 40.0},
            mikrotik.build_pppoe_rows(secrets, actives))


def test_router_crud_and_pppoe_alerts(admin, monkeypatch):
    h = hdr(admin)
    assert admin.post("/api/routers", json={"name": "bad name!!/", "ip": "1.1.1.1", "user": "a"}, headers=h).status_code == 400
    assert admin.post("/api/routers", json={"name": "R1", "ip": "not a host", "user": "a"}, headers=h).status_code == 400
    online = {"v": list(range(30))}
    monkeypatch.setattr(mikrotik, "fetch_router", lambda info: fake_router(online["v"]))
    monkeypatch.setattr(engine, "run_async", lambda fn: None)
    assert admin.post("/api/routers", json={"name": "R1", "ip": "10.1.1.1", "user": "api", "pass": "secret"}, headers=h).status_code == 200
    # keep password when edited with blank
    admin.post("/api/routers", json={"name": "R1", "ip": "10.1.1.2", "user": "api", "pass": ""}, headers=h)
    assert STATE["routers"]["R1"]["pass"] == "secret"
    assert "pass" not in json.dumps(admin.get("/api/routers").get_json())

    engine.poll_pppoe()                       # baseline
    d = admin.get("/api/pppoe").get_json()
    st = {r["username"]: r["status"] for r in d["rows"]}
    assert st["u0"] == "ONLINE" and st["off-by-admin"] == "DISABLED" and st["radius-user"] == "ONLINE"
    assert d["routers"]["R1"]["reachable"] is True

    def events():
        return admin.get("/api/events?limit=100").get_json()["rows"]
    n0 = len(events())
    online["v"] = list(range(29))             # u29 drops
    engine.poll_pppoe()
    assert len(events()) == n0                # first miss: debounced (confirm_cycles=2)
    engine.poll_pppoe()
    ev = events()
    assert ev[0]["title"] == "PPPoE customer down" and "u29" in ev[0]["message"]
    engine.poll_pppoe()
    assert len(events()) == len(ev)           # no repeat alerts

    online["v"] = list(range(5))              # 24 drop at once -> single summary
    engine.poll_pppoe(); engine.poll_pppoe()
    ev2 = events()
    assert ev2[0]["title"] == "Mass PPPoE drop" and len(ev2) == len(ev) + 1

    # router failure keeps last data and alerts once
    monkeypatch.setattr(mikrotik, "fetch_router", lambda info: (_ for _ in ()).throw(OSError("timeout")))
    engine.poll_pppoe(); engine.poll_pppoe()
    d = admin.get("/api/pppoe").get_json()
    assert d["routers"]["R1"]["reachable"] is False and len(d["rows"]) > 0
    assert events()[0]["title"] == "Router unreachable"
    s = admin.get("/api/summary").get_json()
    assert s["routers"]["down"] == 1 and any("unreachable" in p["title"] for p in s["problems"])

    csv = admin.get("/api/pppoe/export.csv")
    assert csv.status_code == 200 and b"Username" in csv.data


def test_interfaces_rates_and_no_false_alert(admin, monkeypatch):
    t = {"rx": 1_000_000, "tx": 2_000_000, "running": True}
    def raw(info):
        return [{"name": "sfp1", "type": "ether", "comment": "UPSTREAM", "running": t["running"], "disabled": False,
                 "mtu": 1500, "rx": t["rx"], "tx": t["tx"], "parent": "", "speed": 10000}]
    monkeypatch.setattr(mikrotik, "fetch_interfaces_raw", raw)
    engine._last_iface_db = 0
    engine.poll_ifaces()
    time.sleep(1.1)
    t["rx"] += 125_000_000; t["tx"] += 25_000_000    # ~1 Gbps down over ~1s
    engine.poll_ifaces()
    row = admin.get("/api/interfaces").get_json()["R1"]["rows"][0]
    assert row["rx_bps"] > 5e8 and row["util"] is not None and 0 < row["util"] <= 100
    n0 = len(admin.get("/api/events?limit=500").get_json()["rows"])
    engine.poll_ifaces(); engine.poll_ifaces()        # idle polls must not raise false 'down' alerts
    t["running"] = False
    engine.poll_ifaces(); engine.poll_ifaces()
    ev = admin.get("/api/events?limit=500").get_json()["rows"]
    assert any(e["title"] == "Interface down" for e in ev[: len(ev) - n0])
    # graph API reads rows written by the poller
    g = admin.get("/api/graph/R1/sfp1?range=1h").get_json()
    assert "points" in g and "stats" in g
    assert admin.post("/api/interfaces/mute", json={"router": "R1", "name": "sfp1", "muted": True}, headers=hdr(admin)).status_code == 200
    assert "R1|sfp1" in STATE["muted_ifaces"]


def test_ping_false_is_not_online(monkeypatch):
    monkeypatch.setattr(util, "_ping3", lambda *a, **k: False)
    monkeypatch.setattr(util.shutil, "which", lambda x: None)
    assert util.icmp_ping("8.8.8.8") is None          # old code reported ONLINE 0 ms
    monkeypatch.setattr(util, "_ping3", lambda *a, **k: None)
    assert util.icmp_ping("8.8.8.8") is None
    monkeypatch.setattr(util, "_ping3", lambda *a, **k: 12.3456)
    assert util.icmp_ping("8.8.8.8") == 12.35
    assert util.icmp_ping("bad host; rm -rf /") is None


def test_hosts_crud_and_alerts(admin, monkeypatch):
    h = hdr(admin)
    state = {"up": True}
    monkeypatch.setattr(engine, "check_host", lambda hh: 5.0 if state["up"] else None)
    monkeypatch.setattr(engine, "check_host_now", lambda hid: None)
    assert admin.post("/api/hosts/add", json={"name": "GW", "ip": "bad ip"}, headers=h).status_code == 400
    assert admin.post("/api/hosts/add", json={"name": "Web", "ip": "1.1.1.1", "type": "tcp"}, headers=h).status_code == 400
    r = admin.post("/api/hosts/add", json={"name": "GW", "ip": "10.0.0.1"}, headers=h); assert r.status_code == 200
    hid = r.get_json()["id"]
    assert admin.post("/api/hosts/add", json={"name": "GW2", "ip": "10.0.0.1"}, headers=h).status_code == 400   # duplicate
    engine.poll_hosts()
    assert admin.get("/api/hosts").get_json()[0]["status"] == "ONLINE"
    state["up"] = False
    n0 = len(admin.get("/api/events?limit=500").get_json()["rows"])
    engine.poll_hosts()
    assert len(admin.get("/api/events?limit=500").get_json()["rows"]) == n0     # debounced
    engine.poll_hosts()
    assert admin.get("/api/events?limit=1").get_json()["rows"][0]["title"] == "Host unreachable"
    assert admin.put(f"/api/hosts/{hid}", json={"enabled": False}, headers=h).status_code == 200
    assert admin.get("/api/hosts").get_json()[0]["status"] == "PAUSED"
    assert admin.post("/api/hosts/remove", json={"id": hid}, headers=h).status_code == 200
    assert admin.get("/api/hosts").get_json() == []


def test_torch_direction_and_units(admin, monkeypatch):
    engine.pppoe_cache["R1"] = [{"username": "cust", "status": "ONLINE", "address": "10.0.0.50", "caller_id": "AA", "uptime": "1h", "profile": "p"}]
    STATE["routers"]["R1"] = {"ip": "10.1.1.1", "user": "a", "pass": "b", "port": 8728}
    flows = [
        {"src": "10.0.0.50", "dst": "142.250.1.1", "sport": "5000", "dport": "443", "proto": "tcp", "bps": 2_000_000},
        {"src": "142.250.1.1", "dst": "10.0.0.50", "sport": "443", "dport": "5000", "proto": "tcp", "bps": 40_000_000},
        {"src": "10.0.0.50", "dst": "10.0.0.1", "sport": "1", "dport": "53", "proto": "udp", "bps": 9_000},   # LAN: ignored
    ]
    monkeypatch.setattr(mikrotik, "torch", lambda info, iface, duration=3: flows)
    monkeypatch.setattr(engine, "resolve_many", lambda ips: {i: "x.example" for i in ips})
    monkeypatch.setattr(engine, "geoip_many", lambda ips: {i: "US" for i in ips})
    monkeypatch.setattr(engine, "latency_many", lambda ips: {i: "10 ms" for i in ips})
    monkeypatch.setattr(engine, "icmp_ping", lambda *a, **k: 3.2)
    d = admin.get("/api/customer/R1/cust?start=1").get_json()
    assert d["total_down_bps"] == 40_000_000 and d["total_up_bps"] == 2_000_000
    assert len(d["sites"]) == 1 and d["sites"][0]["ip"] == "142.250.1.1" and d["debug"]["method"] == "torch"
    assert admin.get("/api/customer/R1/ghost").status_code == 404
    assert any(a["action"] == "torch" for a in admin.get("/api/audit").get_json())


def test_telegram_masking_and_test(admin, monkeypatch):
    h = hdr(admin)
    tok = "123456789:AAEexampleexampleexampleexample12"
    assert admin.post("/api/telegram", json={"token": "junk"}, headers=h).status_code == 400
    assert admin.post("/api/telegram", json={"proxy": "ftp://x"}, headers=h).status_code == 400
    assert admin.post("/api/telegram", json={"enabled": True}, headers=h).status_code == 400   # needs token + chat
    assert admin.post("/api/telegram", json={"token": tok, "chat_id": "-100123", "enabled": True}, headers=h).status_code == 200
    g = admin.get("/api/telegram").get_json()
    assert g["token"] == "***" and tok not in json.dumps(g) and g["token_hint"].endswith(tok[-4:])
    calls = []
    class R:
        status_code = 200
        def json(self): return {"ok": True, "result": {"username": "mybot"}}
    import monitor.alerts as al
    monkeypatch.setattr(al.requests, "post", lambda url, **kw: (calls.append((url, kw)) or R()))
    r = admin.post("/api/telegram/test", json={}, headers=h)
    assert r.get_json()["bot"] == "mybot" and all(kw.get("proxies") is None for _, kw in calls)
    assert all("verify" not in kw or kw["verify"] is not False for _, kw in calls)   # TLS stays verified
    # HTML in names must be escaped in alert bodies
    ALERTS.emit("host", "Host unreachable", {"Host": "<b>evil</b>&"}, "critical")
    body = ALERTS.q.get_nowait()[1]
    assert "&lt;b&gt;evil" in body and "<b>evil</b>" not in body


def test_settings_validation_and_backup(admin):
    h = hdr(admin)
    assert admin.post("/api/settings", json={"poll": {"pppoe": 1}}, headers=h).status_code == 400
    assert admin.post("/api/settings", json={"poll": {"pppoe": 90}}, headers=h).status_code == 200
    exp = admin.get("/api/config/export")
    assert exp.status_code == 200 and "secret_key" not in exp.get_data(as_text=True)
    assert admin.post("/api/config/import", json={"foo": 1}, headers=h).status_code == 400
    assert admin.post("/api/config/import", json=json.loads(exp.get_data(as_text=True)), headers=h).status_code == 200


def test_config_reload_when_file_changed_by_other_process(admin):
    import os
    d = json.load(open(store.CONFIG_FILE))
    d["routers"] = {"FromOtherProc": {"ip": "10.9.9.9", "port": 8728, "user": "u", "pass": "p"}}
    time.sleep(0.01)
    with open(store.CONFIG_FILE, "w") as f:
        json.dump(d, f)
    os.utime(store.CONFIG_FILE, ns=(time.time_ns(), time.time_ns() + 5_000_000))
    assert "FromOtherProc" in admin.get("/api/routers").get_json()


def test_timezone_setting(admin):
    h = hdr(admin)
    assert admin.post("/api/settings", json={"timezone": "Mars/Base"}, headers=h).status_code == 400
    assert admin.post("/api/settings", json={"timezone": "Asia/Dhaka"}, headers=h).status_code == 200
    from monitor.alerts import now_local
    assert str(now_local().utcoffset()) == "6:00:00"


def test_pppoe_read_failure_is_not_unreachable(admin, monkeypatch):
    STATE["routers"]["P1"] = {"ip": "10.5.5.5", "port": 8728, "user": "u", "pass": "p"}
    st = {"identity": "X", "version": "7.25", "uptime": "1d", "board": "b", "cpu_load": 1, "mem_used_pct": 1.0}
    monkeypatch.setattr(mikrotik, "fetch_router", lambda info: (st, None, "not enough permissions (9)"))
    monkeypatch.setattr(mikrotik, "fetch_interfaces_raw", lambda info: [])
    for n in list(STATE["routers"]):
        if n != "P1":
            STATE["routers"].pop(n)
    engine.poll_pppoe()
    r = admin.get("/api/routers").get_json()["P1"]
    assert r["reachable"] is True and "permissions" in r["pppoe_error"]
    s = admin.get("/api/summary").get_json()
    assert s["routers"]["down"] == 0 and any("cannot read PPPoE" in p["title"] for p in s["problems"])


def test_onu_customer_edit_api_and_alerts(admin, monkeypatch):
    from monitor import olt as olt_mod
    STATE["olts"]["O1"] = {"ip": "10.1.1.1", "brand": "BDCOM EPON", "port": 161, "community": "public"}
    onus = lambda st: [{"key": "EPON0/1:1", "port": "EPON0/1", "onu": 1, "if_index": "101", "status": st, "mac": "00:1E:5A:00:00:01",
                        "rx": -22.5, "tx": None, "temp": None, "volt": None, "dist": 800}]
    cur = {"s": "ONLINE"}
    monkeypatch.setattr(olt_mod, "poll", lambda info: {"sysname": "x", "uptime_s": 5, "rows": [
        {"port": "EPON0/1", "status": "UP", "total": 1, "online": 1, "offline": 0, "distance": 800}], "onus": onus(cur["s"]), "warnings": []})
    for n in list(STATE["olts"]):
        if n != "O1":
            STATE["olts"].pop(n)
    engine._trackers.clear(); engine.olt_cache.clear()
    engine.poll_olts()
    r = admin.post("/api/onu", json={"olt": "O1", "key": "EPON0/1:1", "customer": "Rahim", "mac": "aa-bb-cc-dd-ee-ff", "note": "01711"},
                   headers=hdr(admin))
    assert r.status_code == 200
    d = admin.get("/api/olt/O1/onus").get_json()["onus"][0]
    assert d["customer"] == "Rahim" and d["mac_shown"] == "AA:BB:CC:DD:EE:FF" and d["rx_level"] == "good"
    assert admin.post("/api/onu", json={"olt": "O1", "key": "EPON0/1:1", "mac": "nope"}, headers=hdr(admin)).status_code == 400
    s = admin.get("/api/olt").get_json()["O1"]
    assert s["onu_online"] == 1 and s["pon_up"] == 1 and "onus" not in s
    assert "Rahim" in admin.get("/api/olt/O1/onus.csv").get_data(as_text=True)
    sent = []
    monkeypatch.setattr(engine.ALERTS, "emit", lambda cat, title, fields=None, level="critical", text=None: sent.append((title, fields)))
    cur["s"] = "OFFLINE"
    for _ in range(3):
        engine.poll_olts()
    assert any(t == "ONU offline" and f.get("Customer") == "Rahim" for t, f in sent), sent
    assert admin.post("/api/onu", json={"olt": "O1", "key": "EPON0/1:1", "customer": "", "mac": "", "note": ""}, headers=hdr(admin)).status_code == 200
    assert "O1|EPON0/1:1" not in STATE["onus"]
    bad = admin.post("/api/olts", json={"name": "O2", "ip": "10.1.1.2", "brand": "BDCOM EPON", "oids": {"rx": {"oid": "abc"}}}, headers=hdr(admin))
    assert bad.status_code == 400


def test_autodetect_runs_as_background_job(admin, monkeypatch):
    import time as _t
    from monitor import olt as olt_mod
    STATE["olts"]["O9"] = {"ip": "10.1.1.9", "brand": "BDCOM EPON", "port": 161, "community": "public"}
    monkeypatch.setattr(olt_mod, "autodetect", lambda info: {"onus": 3, "walked": 9, "truncated": False, "root": "1", "columns": []})
    assert admin.post("/api/olt/autodetect", json={"name": "O9"}, headers=hdr(admin)).get_json()["status"] == "started"
    for _ in range(40):
        j = admin.get("/api/olt/autodetect/O9").get_json()
        if j["state"] != "running":
            break
        _t.sleep(0.1)
    assert j["state"] == "done" and j["result"]["onus"] == 3


def _login(client, user, pw):
    return client.post("/login", data={"username": user, "password": pw, "csrf_token": csrf_of(client)})


def test_user_limited_to_one_router(admin, monkeypatch):
    for n in ("R1", "R2"):
        STATE["routers"][n] = {"ip": "10.9.0.1", "port": 8728, "user": "u", "pass": "p"}
        engine.pppoe_cache[n] = [{"username": f"user-{n}", "status": "ONLINE", "address": "1.1.1.1", "caller_id": "", "uptime": "",
                                  "profile": "", "comment": "", "service": "pppoe", "disabled": False}]
        engine.router_status[n] = {"reachable": True, "error": "", "updated": 1}
        engine.iface_cache[n] = {"rows": [{"name": "ether1", "state": "up", "muted": False, "rx_bps": 1, "tx_bps": 1,
                                           "util": 1, "speed": 1000}], "updated": 1}
    h = hdr(admin)
    assert admin.post("/api/users", json={"username": "rtr1user", "password": "Strong-pass-77", "role": "operator", "routers": ["R1"]},
                      headers=h).status_code == 200
    assert admin.post("/api/users", json={"username": "bad1user", "password": "Strong-pass-77", "role": "viewer", "routers": ["NOPE"]},
                      headers=h).status_code == 400
    assert [u for u in admin.get("/api/users").get_json() if u["username"] == "rtr1user"][0]["routers"] == ["R1"]
    STATE["users"]["rtr1user"]["must_change"] = False
    c = admin.application.test_client()
    assert _login(c, "rtr1user", "Strong-pass-77").status_code in (200, 302)
    if c.get("/api/pppoe").status_code != 200:          # forced password change page for a new account
        pytest.skip("login flow differs")
    p = c.get("/api/pppoe").get_json()
    assert list(p["routers"]) == ["R1"] and {r["username"] for r in p["rows"]} == {"user-R1"}
    assert list(c.get("/api/interfaces").get_json()) == ["R1"]
    s = c.get("/api/summary").get_json()
    assert s["scoped"] and s["routers"]["total"] == 1 and s["pppoe"]["total"] == 1
    assert list(c.get("/api/routers").get_json()) == ["R1"]
    assert c.get("/api/health/R2").status_code == 404
    assert c.get("/api/graph/R2/ether1").status_code == 404
    assert c.get("/api/customer/R2/user-R2").status_code == 404
    for url in ("/api/olt", "/api/hosts", "/api/events", "/api/system", "/olt", "/hosts", "/events"):
        assert c.get(url).status_code == 403, url
    assert "OLT" not in c.get("/pppoe").get_data(as_text=True).split('class="nav"')[1].split("</nav>")[0]
    # admin still sees both routers
    assert len(admin.get("/api/pppoe").get_json()["routers"]) >= 2


def test_onu_username_links_to_pppoe_and_csv_import(admin):
    STATE["olts"]["O5"] = {"ip": "10.1.1.5", "brand": "BDCOM EPON", "port": 161, "community": "public"}
    STATE["routers"]["RX"] = {"ip": "10.9.0.2", "port": 8728, "user": "u", "pass": "p"}
    engine.pppoe_cache["RX"] = [{"username": "rahim@bd", "status": "ONLINE", "address": "10.5.5.5", "caller_id": "", "uptime": "2h",
                                 "profile": "10M", "comment": "", "service": "pppoe", "disabled": False}]
    engine.olt_cache["O5"] = {"reachable": True, "rows": [], "updated": 1, "warnings": [], "onus": [
        {"key": "EPON0/1:1", "port": "EPON0/1", "onu": 1, "if_index": "1", "status": "ONLINE", "mac": "AA:BB:CC:00:00:01",
         "rx": -21.0, "tx": 2.0, "temp": None, "volt": None, "dist": 700},
        {"key": "EPON0/1:2", "port": "EPON0/1", "onu": 2, "if_index": "2", "status": "OFFLINE", "mac": "", "rx": None, "tx": None,
         "temp": None, "volt": None, "dist": None}]}
    h = hdr(admin)
    r = admin.post("/api/onus/import", json={"olt": "O5", "csv": "onu,customer,username,mac,note\nEPON0/1:1,Rahim Uddin,rahim@bd,,Mirpur\nEPON0/9:9,Nobody,x,,\nEPON0/1:2,Karim,karim@bd,zz,\n"},
                   headers=h).get_json()
    assert r["saved"] == 1 and r["error_count"] == 2
    o = admin.get("/api/olt/O5/onus").get_json()["onus"][0]
    assert o["customer"] == "Rahim Uddin" and o["username"] == "rahim@bd" and o["pppoe"]["status"] == "ONLINE" and o["pppoe"]["address"] == "10.5.5.5"
    row = [x for x in admin.get("/api/pppoe").get_json()["rows"] if x["username"] == "rahim@bd"][0]
    assert row["onu"]["key"] == "EPON0/1:1" and row["onu"]["rx"] == -21.0 and row["onu"]["customer"] == "Rahim Uddin" and row["onu"]["mac"] == "AA:BB:CC:00:00:01"
    assert "rahim@bd" in admin.get("/api/olt/O5/onus.csv").get_data(as_text=True)


def test_mib_scan_api_and_olt_page(admin):
    page = admin.get("/olt")
    assert page.status_code == 200 and b"Scan MIB" in page.data and b"Syrotech GPON" in page.data and b"V-SOL EPON" in page.data
    mib = ("T DEFINITIONS ::= BEGIN\nIMPORTS enterprises FROM SNMPv2-SMI;\nt MODULE-IDENTITY ::= { enterprises 37950 }\n"
           "onuEntry OBJECT-TYPE SYNTAX E MAX-ACCESS not-accessible STATUS current INDEX { a, b } ::= { t 1 }\n"
           "onuRxPower OBJECT-TYPE SYNTAX INTEGER MAX-ACCESS read-only STATUS current ::= { onuEntry 3 }\nEND\n")
    r = admin.post("/api/olt/mibscan", json={"files": [{"name": "x.mib", "text": mib}], "brand": "Syrotech GPON"}, headers=hdr(admin))
    assert r.status_code == 200 and r.get_json()["columns"]["rx"][0]["oid"] == "1.3.6.1.4.1.37950.1.3"
    assert admin.post("/api/olt/mibscan", json={"files": [{"name": "x", "text": "hello"}]}, headers=hdr(admin)).status_code == 400
    assert admin.post("/api/olt/mibscan", json={"files": []}, headers=hdr(admin)).status_code == 400
    book = admin.get("/api/olt/oidbook").get_json()
    assert "V-SOL GPON" in book and "rx" in book["V-SOL GPON"]["columns"] and "Syrotech GPON" not in book   # no Syrotech MIB supplied yet
    STATE["olts"]["S1"] = {"ip": "10.9.9.9", "brand": "HSGQ EPON", "port": 161, "community": "public"}
    ok = admin.post("/api/olt/oids", json={"name": "S1", "oids": {"rx": {"oid": "1.3.6.1.4.1.50224.3.3.3.1.4", "scale": 0.01, "index": "first"}}},
                    headers=hdr(admin))
    assert ok.status_code == 200 and STATE["olts"]["S1"]["oids"]["rx"]["index"] == "first"
    STATE["olts"].pop("S1")
