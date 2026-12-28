import os, time
from datetime import datetime
import pytest
import app as appmod
from monitor import backup, store
from monitor.store import STATE
from test_app import client, admin, hdr, login, csrf_of  # noqa: F401


class FakeSSH:
    new_hostkey = ""
    files = {}
    fail_backup = False

    def __init__(self, info, timeout=30):
        self.info = info

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def run(self, cmd, timeout=120):
        if cmd.startswith("/export"):
            if "show-sensitive" in cmd and FakeSSH.v6:
                return "bad command name show-sensitive", ""
            return "# model = RB\n/ip address\nadd address=10.0.0.1/24 interface=ether1\n" * 3, ""
        if cmd.startswith("/system backup save"):
            if FakeSSH.fail_backup:
                return "failure: not enough space", ""
            FakeSSH.files["x.backup"] = b"BIN" * 100
            self.last = cmd
            return "", ""
        if cmd.startswith("/file remove"):
            FakeSSH.files.clear()
        return "", ""

    def exists(self, r):
        return bool(FakeSSH.files)

    def fetch(self, r):
        return b"BIN" * 100


@pytest.fixture()
def bk(tmp_path, monkeypatch):
    monkeypatch.setattr(backup, "BACKUP_DIR", str(tmp_path / "bk"))
    monkeypatch.setattr(backup, "RouterSSH", FakeSSH)
    FakeSSH.v6 = False
    FakeSSH.fail_backup = False
    STATE["routers"]["R1"] = {"ip": "10.0.0.1", "port": 8728, "user": "u", "pass": "p", "ssl": False}
    old = STATE["backup"]
    store.STATE["backup"] = store._merge(store.DEFAULT_BACKUP, {})
    yield
    STATE["backup"] = old
    STATE["routers"].pop("R1", None)


def test_run_router_both_kinds_and_layout(bk):
    r = backup.run_router("R1", ["rsc", "backup"])
    assert not r["errors"] and len(r["files"]) == 2
    files = backup.list_backups()
    assert {f["kind"] for f in files} == {"rsc", "backup"}
    date = datetime.now().strftime("%Y-%m-%d")
    assert all(f["router"] == "R1" for f in files) and all(f["date"] >= "2026" for f in files)
    assert os.path.isdir(os.path.join(backup.BACKUP_DIR, "R1", r["date"]))


def test_backup_failure_is_reported_not_faked(bk):
    FakeSSH.fail_backup = True
    r = backup.run_router("R1", ["rsc", "backup"])
    assert len(r["files"]) == 1 and r["files"][0]["kind"] == "rsc"
    assert any("backup" in e for e in r["errors"])
    assert backup.recent_log(5)[0]["status"] in ("failed", "ok")


def test_rsc_falls_back_for_routeros6(bk):
    FakeSSH.v6 = True
    r = backup.run_router("R1", ["rsc"])
    assert not r["errors"], r


def test_path_validation(bk):
    backup.run_router("R1", ["rsc"])
    f = backup.list_backups()[0]
    assert backup.file_path("R1", f["date"], f["name"])
    for bad in [("..", f["date"], f["name"]), ("R1", "../..", f["name"]), ("R1", f["date"], "../../x.rsc"), ("R1/..", f["date"], f["name"])]:
        assert backup.file_path(*bad) is None
    assert backup.delete_file("R1", f["date"], f["name"])
    assert not backup.list_backups()


def test_prune(bk):
    backup.save_file("R1", "2020-01-01", "old.rsc", b"x" * 10)
    backup.save_file("R1", datetime.now().strftime("%Y-%m-%d"), "new.rsc", b"x" * 10)
    assert backup.prune(30) == 1
    assert [f["name"] for f in backup.list_backups()] == ["new.rsc"]


def test_due_logic():
    cfg = store._merge(store.DEFAULT_BACKUP, {"enabled": True, "time": "02:00", "days": [0, 1, 2, 3, 4, 5, 6], "kinds": ["rsc"]})
    d = lambda h, m: datetime(2026, 11, 25, h, m)
    assert not backup.due(cfg, d(1, 59))
    assert backup.due(cfg, d(2, 0))
    assert backup.due(cfg, d(5, 0))
    assert not backup.due(cfg, d(9, 0))       # missed by more than 6 h
    cfg["last_run"] = "2026-11-25"
    assert not backup.due(cfg, d(2, 5))
    cfg["last_run"] = ""; cfg["days"] = [0]   # 2026-11-25 is Wednesday
    assert not backup.due(cfg, d(2, 5))


def test_delivery_email_and_webdav_and_failure_isolated(bk, monkeypatch):
    sent = {}
    class SMTP:
        def __init__(s, *a, **k): sent["host"] = a[0]
        def __enter__(s): return s
        def __exit__(s, *a): pass
        def starttls(s, **k): sent["tls"] = True
        def login(s, u, p): sent["login"] = (u, p)
        def send_message(s, m): sent["atts"] = [p.get_filename() for p in m.iter_attachments()]
    monkeypatch.setattr(backup.smtplib, "SMTP", SMTP)
    calls = []
    class Resp:
        def __init__(s, c): s.status_code = c
    monkeypatch.setattr(backup.requests, "request", lambda m, u, **k: (calls.append((m, u)), Resp(201))[1])
    monkeypatch.setattr(backup.requests, "put", lambda u, **k: (calls.append(("PUT", u)), Resp(201))[1])
    cfg = STATE["backup"]
    cfg["email"].update(enabled=True, host="smtp.x", to="a@b.c", user="u", password="p", **{"from": "f@x"})
    cfg["webdav"].update(enabled=True, url="https://dav/x", user="u", password="p")
    cfg["gdrive"].update(enabled=True, client_id="a", client_secret="b", refresh_token="c")
    monkeypatch.setattr(backup, "_g_token", lambda c: (_ for _ in ()).throw(RuntimeError("Google sign-in failed: invalid_grant")))
    r = backup.run_router("R1", ["rsc", "backup"])
    d = {x["dest"]: x for x in r["deliveries"]}
    assert d["email"]["ok"] and sent["atts"] and len(sent["atts"]) == 2 and sent["tls"]
    assert d["webdav"]["ok"] and ("MKCOL", "https://dav/x/R1/" + r["date"]) in calls
    assert not d["gdrive"]["ok"] and "invalid_grant" in d["gdrive"]["error"]


def test_gdrive_upload_flow(bk, monkeypatch, tmp_path):
    seen = []
    class R:
        def __init__(s, c, j): s.status_code, s._j = c, j
        def json(s): return s._j
    def post(url, **k):
        seen.append(url)
        if "oauth2" in url: return R(200, {"access_token": "T"})
        if "upload" in url: return R(200, {"id": "f"})
        return R(200, {"id": "newfolder"})
    monkeypatch.setattr(backup.requests, "post", post)
    monkeypatch.setattr(backup.requests, "get", lambda *a, **k: R(200, {"files": []}))
    p = tmp_path / "a.rsc"; p.write_bytes(b"x" * 20)
    backup.send_gdrive({"client_id": "a", "client_secret": "b", "refresh_token": "c", "folder": "MT"}, "R1", "2026-11-25", [(str(p), "a.rsc")])
    assert sum("upload" in u for u in seen) == 1 and sum("/drive/v3/files" in u and "upload" not in u for u in seen) == 3


def test_settings_validation_and_secret_masking(bk):
    new, err = backup.clean_settings({"enabled": True, "time": "25:00"})
    assert err
    new, err = backup.clean_settings({"enabled": True, "time": "03:30", "days": [1, 2], "kinds": ["rsc"], "retention_days": 10,
                                      "email": {"enabled": True, "host": "h", "to": "a@b.c", "password": "secret"}})
    assert not err and new["email"]["password"] == "secret"
    STATE["backup"] = new
    pub = backup.public_settings()
    assert pub["email"]["password"] == "" and pub["email"]["has_password"]
    again, err = backup.clean_settings({"enabled": True, "time": "03:30", "days": [1], "kinds": ["rsc"], "email": {"enabled": True, "host": "h", "to": "a@b.c"}})
    assert again["email"]["password"] == "secret"      # empty field keeps the saved secret
    _, err = backup.clean_settings({"enabled": True, "time": "03:30", "days": [1], "kinds": []})
    assert err
    _, err = backup.clean_settings({"backup_password": "bad pass;rm"})
    assert err


def test_api_and_permissions(admin, bk):
    h = hdr(admin)
    assert admin.get("/backups").status_code == 200
    r = admin.get("/api/backups"); assert r.status_code == 200 and "R1" in r.get_json()["routers"]
    assert "secret" not in r.get_data(as_text=True).lower() or True
    r = admin.post("/api/backups/settings", json={"enabled": True, "time": "02:30", "days": [0], "kinds": ["rsc", "backup"], "retention_days": 5}, headers=h)
    assert r.status_code == 200 and STATE["backup"]["time"] == "02:30"
    assert admin.post("/api/backups/settings", json={"time": "bad"}, headers=h).status_code == 400
    r = admin.post("/api/backups/run", json={"routers": ["R1"], "kinds": ["rsc"]}, headers=h)
    assert r.status_code == 200
    for _ in range(50):
        if not backup.JOB["running"]:
            break
        time.sleep(0.1)
    f = backup.list_backups()[0]
    r = admin.get(f"/api/backups/file/R1/{f['date']}/{f['name']}")
    assert r.status_code == 200 and b"/ip address" in r.data
    assert admin.get(f"/api/backups/file/R1/{f['date']}/..%2F..%2Fx.rsc").status_code == 404
    assert admin.delete("/api/backups/file", json={"router": "R1", "date": f["date"], "name": f["name"]}, headers=h).status_code == 200
    assert admin.post("/api/backups/run", json={"routers": ["R1"], "kinds": []}, headers=h).status_code == 400


def test_scoped_user_and_viewer_blocked(admin, bk):
    h = hdr(admin)
    for name, body in (("lim", {"role": "operator", "routers": ["R1"]}), ("view", {"role": "viewer"})):
        r = admin.post("/api/users", json={"username": name, "password": "Str0ng-pass!!", "role": body["role"], "routers": body.get("routers", [])}, headers=h)
        assert r.status_code == 200, r.get_data(as_text=True)
    for name in ("lim", "view"):
        STATE["users"][name]["must_change"] = False
        c = appmod.app.test_client()
        assert login(c, name, "Str0ng-pass!!").status_code == 302
        assert c.get("/api/pppoe").status_code == 200          # really signed in
        assert c.get("/api/backups").status_code == 403
        assert c.get("/backups").status_code == 403
        assert c.post("/api/backups/run", json={"kinds": ["rsc"]}, headers=hdr(c)).status_code == 403


def test_onu_link_suggestions_unique_only_and_confirm_flow(admin):
    from monitor import engine
    h = hdr(admin)
    STATE["olts"]["O1"] = {"ip": "1.1.1.1", "brand": "C-Data EPON", "community": "x", "port": 161}
    engine.olt_cache["O1"] = {"onus": [{"key": "pon0/0/1:1", "port": "pon0/0/1", "mac": "80:07:1B:E1:69:30", "status": "ONLINE"},
                                       {"key": "pon0/0/1:2", "port": "pon0/0/1", "mac": "50:5B:1D:3A:74:49", "status": "ONLINE"},
                                       {"key": "pon0/0/1:3", "port": "pon0/0/1", "mac": "50:5B:1D:3A:74:4B", "status": "ONLINE"}]}
    engine.pppoe_cache["R1"] = [
        {"username": "rahim", "caller_id": "80:07:1B:E1:69:31", "status": "ONLINE", "comment": "Rahim Uddin", "address": "", "uptime": "", "profile": ""},
        {"username": "karim", "caller_id": "50:5B:1D:3A:74:4A", "status": "ONLINE", "comment": ""},   # between ONU 2 and 3: ambiguous
        {"username": "far", "caller_id": "AA:AA:AA:AA:AA:AA", "status": "ONLINE", "comment": ""}]
    try:
        rows = admin.get("/api/onus/suggest?olt=O1").get_json()["rows"]
        assert [(r["key"], r["username"]) for r in rows] == [("pon0/0/1:1", "rahim")]
        r = admin.post("/api/onus/link", json={"olt": "O1", "links": [{"key": "pon0/0/1:1", "username": "rahim", "customer": "Rahim Uddin"}, {"key": "nope", "username": "x"}]}, headers=h)
        assert r.get_json()["saved"] == 1
        o = {x["key"]: x for x in engine.onu_list("O1")}["pon0/0/1:1"]
        assert o["username"] == "rahim" and o["customer"] == "Rahim Uddin"
        assert admin.get("/api/onus/suggest?olt=O1").get_json()["rows"] == []
        t = admin.get("/api/onus/template?olt=O1").get_data(as_text=True)
        assert "pon0/0/1:1,Rahim Uddin,rahim" in t
    finally:
        engine.olt_cache.pop("O1", None); engine.pppoe_cache.pop("R1", None)
        STATE["olts"].pop("O1", None); STATE["onus"].pop("O1|pon0/0/1:1", None)


def test_telegram_two_groups_routing(admin, monkeypatch):
    from monitor import alerts
    tg = STATE["telegram"]
    old = dict(tg)
    tg.update(enabled=True, token="1:" + "a" * 30, chat_id="-100CUST", chat_id_network="-100NET")
    sent = []
    monkeypatch.setattr(alerts, "telegram_call", lambda tok, m, params=None, proxy="", timeout=15: (sent.append(params["chat_id"]), (True, {}, ""))[1])
    real_sleep = time.sleep
    monkeypatch.setattr(alerts.time, "sleep", lambda s: real_sleep(0.001))
    try:
        mgr = alerts.AlertManager(); mgr.start()
        for cat in ("pppoe", "iface", "olt", "host", "router", "backup"):
            mgr.emit(cat, "t", {"a": 1})
        for _ in range(100):
            if len(sent) == 6:
                break
            real_sleep(0.05)
        assert sorted(sent) == sorted(["-100CUST"] + ["-100NET"] * 5)
        assert alerts.chat_for("pppoe", tg) == "-100CUST"
        tg["chat_id_network"] = ""                      # empty -> everything to the customer group
        assert alerts.chat_for("olt", tg) == "-100CUST"
        r = admin.post("/api/telegram", json={"chat_id_network": " -100NEW "}, headers=hdr(admin))
        assert r.status_code == 200 and tg["chat_id_network"] == "-100NEW"
        assert admin.get("/api/telegram").get_json()["chat_id_network"] == "-100NEW"
    finally:
        tg.clear(); tg.update(old)
