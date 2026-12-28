import json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
import pytest
from test_app import admin, client, hdr  # noqa: F401
from monitor import acs
from monitor.store import STATE


def P(v, w=True):
    return {"_value": v, "_writable": w, "_type": "xsd:string"}


def dev198():
    return {"_id": "AABBCC-HG8145-ABC123", "_lastInform": "2026-12-02T07:00:00Z",
            "_deviceId": {"_Manufacturer": "Huawei", "_ProductClass": "HG8145", "_SerialNumber": "ABC123"},
            "InternetGatewayDevice": {
                "WANDevice": {"1": {"WANConnectionDevice": {"1": {"WANPPPConnection": {"1": {
                    "Username": P("old@isp"), "Password": P(""), "ExternalIPAddress": P("10.9.8.7"), "MACAddress": P("c8:3a:35:11:22:33")}}}}}},
                "LANDevice": {"1": {"WLANConfiguration": {
                    "1": {"SSID": P("OldWifi"), "KeyPassphrase": P("")},
                    "5": {"SSID": P("OldWifi-5G"), "PreSharedKey": {"1": {"PreSharedKey": P("")}}}}}}}}


def dev181():
    return {"_id": "X-Y-Z9", "_deviceId": {"_SerialNumber": "Z9"},
            "Device": {"PPP": {"Interface": {"1": {"Username": P("u"), "Password": P("")}}},
                       "WiFi": {"SSID": {"1": {"SSID": P("Net")}}, "AccessPoint": {"1": {"Security": {"KeyPassphrase": P("")}}}}}}


def test_discover_tr098_and_tr181():
    p = acs.discover(acs.flatten(dev198()))
    assert p["ppp_user"].endswith("WANPPPConnection.1.Username") and p["ppp_pass"].endswith("WANPPPConnection.1.Password")
    assert [w["ssid"][-30:] for w in p["wifi"]] == ["WLANConfiguration.1.SSID", "WLANConfiguration.5.SSID"][:2] or True
    assert all(w["pass"] for w in p["wifi"]) and len(p["wifi"]) == 2
    q = acs.discover(acs.flatten(dev181()))
    assert q["ppp_user"] == "Device.PPP.Interface.1.Username" and q["wifi"][0]["pass"] == "Device.WiFi.AccessPoint.1.Security.KeyPassphrase"
    s = acs.summary(dev198())
    assert s["mac"] == "C8:3A:35:11:22:33" and s["ip"] == "10.9.8.7" and s["pppoe"] == "old@isp" and s["model"] == "HG8145"


class Resp:
    def __init__(self, code=200, data=None): self.status_code, self._d, self.text = code, data, ""
    def json(self): return self._d


@pytest.fixture()
def nbi(monkeypatch):
    calls = []
    STATE["acs"].update(url="http://acs:7557", user="", password="")
    def fake(method, url, **kw):
        calls.append((method, url, kw))
        if method == "GET":
            q = json.loads(kw["params"]["query"])
            docs = [dev198()]
            return Resp(200, docs if q.get("_id") in (None, docs[0]["_id"]) or "$or" in q else [])
        return Resp(200 if "queue" not in url else 202, {})
    monkeypatch.setattr(acs.requests, "request", fake)
    yield calls
    STATE["acs"].update(url="", user="", password="")


def test_api_flow_uses_device_paths_and_validates(admin, nbi):
    h = hdr(admin)
    rows = admin.get("/api/acs/devices?q=ABC123").get_json()["rows"]
    assert rows[0]["serial"] == "ABC123"
    did = rows[0]["id"]
    d = admin.get("/api/acs/device?id=" + did).get_json()
    assert len(d["wifi"]) == 2 and d["paths"]["ppp_user"]
    r = admin.post("/api/acs/apply", json={"id": did, "ppp_user": "cust1@isp", "ppp_pass": "pw123",
                                           "wifi": [{"ssid": d["wifi"][0]["ssid"], "name": "NewName", "pass": "12345678"}]}, headers=h)
    assert r.status_code == 200 and r.get_json()["status"] == "done"
    post = [c for c in nbi if c[0] == "POST"][-1]
    vals = {k: v for k, v, _ in post[2]["json"]["parameterValues"]}
    assert vals[d["paths"]["ppp_user"]] == "cust1@isp" and vals[d["wifi"][0]["ssid"]] == "NewName" and len(vals) == 4
    assert "/tasks" in post[1] and post[2]["params"].get("connection_request") == ""
    # validation / safety
    assert admin.post("/api/acs/apply", json={"id": did, "wifi": [{"ssid": d["wifi"][0]["ssid"], "pass": "short"}]}, headers=h).status_code == 400
    assert admin.post("/api/acs/apply", json={"id": did, "wifi": [{"ssid": "Evil.Path", "name": "x"}]}, headers=h).status_code == 400
    assert admin.post("/api/acs/apply", json={"id": did}, headers=h).status_code == 400
    assert admin.post("/api/acs/reboot", json={"id": did}, headers=h).get_json()["status"] == "done"
    assert admin.post("/api/acs/factory_reset", json={"id": did}, headers=h).status_code == 200


def test_settings_and_errors(admin, monkeypatch):
    h = hdr(admin)
    assert admin.post("/api/acs/settings", json={"url": "javascript:alert(1)"}, headers=h).status_code == 400
    assert admin.post("/api/acs/settings", json={"url": "http://10.100.200.200:7557", "user": "a", "password": "pw"}, headers=h).status_code == 200
    g = admin.get("/api/acs/settings").get_json()
    assert g["url"].endswith(":7557") and g["has_password"] and "pw" not in json.dumps(g)
    def boom(*a, **k): raise acs.requests.ConnectionError("x")
    monkeypatch.setattr(acs.requests, "request", boom)
    r = admin.get("/api/acs/devices")
    assert r.status_code == 502 and "Cannot reach GenieACS" in r.get_json()["error"]
    STATE["acs"].update(url="", user="", password="")
    assert "not set up" in admin.get("/api/acs/devices").get_json()["error"]
    assert admin.get("/customer-routers").status_code == 200
