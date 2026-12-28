"""GenieACS (TR-069) client: find customer routers/ONTs by MAC or serial, set PPPoE and WiFi, reboot.

Talks to the GenieACS NBI (default port 7557). Parameter paths differ between devices (TR-098 InternetGatewayDevice.*
and TR-181 Device.*), so the paths are found in each device's own data tree and shown to the operator."""
import json
import re
import threading
from urllib.parse import quote

import requests

from . import store

TIMEOUT = 20
MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}[:-]?){5}[0-9A-Fa-f]{2}$")


class AcsError(Exception):
    pass


scope_panel = store.scope_panel


def _cfg():
    p = store.scoped_panel()
    c = store.panel_acs(p) if p else store.STATE["acs"]
    if not c.get("url"):
        raise AcsError("GenieACS is not set up yet. Enter its URL (for example http://10.100.200.200:7557) first")
    return c


def _req(method, path, **kw):
    c = _cfg()
    auth = (c["user"], c["password"]) if c["user"] else None
    try:
        r = requests.request(method, c["url"].rstrip("/") + path, auth=auth, timeout=kw.pop("timeout", TIMEOUT), **kw)
    except requests.RequestException as e:
        raise AcsError(f"Cannot reach GenieACS: {e.__class__.__name__}") from e
    if r.status_code == 401:
        raise AcsError("GenieACS refused the login (401). Check the user and password")
    if r.status_code >= 400:
        raise AcsError(f"GenieACS error {r.status_code}: {r.text[:150]}")
    return r


def flatten(node, prefix="", out=None):
    """GenieACS device tree -> {"A.B.C": {"v": value, "w": writable}}"""
    out = {} if out is None else out
    if not isinstance(node, dict):
        return out
    for k, v in node.items():
        if k.startswith("_") and k != "_value":
            continue
        if isinstance(v, dict):
            if "_value" in v and "_object" not in v:
                out[(prefix + k)] = {"v": v["_value"], "w": bool(v.get("_writable"))}
            else:
                flatten(v, prefix + k + ".", out)
    return out


def _first(flat, pred):
    for k in sorted(flat):
        if pred(k, flat[k]):
            return k
    return None


def discover(flat):
    """Find the parameter paths we can change on this device. Missing ones are None."""
    paths = {}
    ppp = [k for k in sorted(flat) if k.endswith(".Username") and ("WANPPPConnection" in k or "PPP.Interface" in k)]
    paths["ppp_user"] = ppp[0] if ppp else None
    paths["ppp_pass"] = paths["ppp_user"][:-8] + "Password" if ppp else None
    ssids = [k for k in sorted(flat) if (re.search(r"WLANConfiguration\.\d+\.SSID$", k) or re.search(r"WiFi\.SSID\.\d+\.SSID$", k))]
    # first SSID = usually the 2.4 GHz network; the list is given so 5 GHz can be picked
    paths["wifi"] = []
    for k in ssids:
        if "WLANConfiguration" in k:
            base = k[:-4]
            pw = _first(flat, lambda x, _v: x.startswith(base) and (x.endswith("KeyPassphrase") or x.endswith("PreSharedKey.1.PreSharedKey")))
        else:
            idx = re.search(r"WiFi\.SSID\.(\d+)\.", k).group(1)
            pw = _first(flat, lambda x, _v: x == f"Device.WiFi.AccessPoint.{idx}.Security.KeyPassphrase")
        paths["wifi"].append({"ssid": k, "pass": pw, "name": flat[k]["v"]})
    return paths


def _mac(flat):
    k = _first(flat, lambda x, v: x.endswith("MACAddress") and ("WAN" in x or "Ethernet.Interface.1." in x or "Ethernet.Link.1." in x) and MAC_RE.match(str(v["v"])))
    k = k or _first(flat, lambda x, v: x.endswith("MACAddress") and MAC_RE.match(str(v["v"])))
    if not k:
        return ""
    h = re.sub(r"[^0-9A-Fa-f]", "", str(flat[k]["v"])).upper()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def summary(doc):
    flat = flatten(doc)
    did = doc.get("_deviceId", {}) or {}
    wan = _first(flat, lambda x, v: x.endswith("ExternalIPAddress") and str(v["v"]) not in ("", "0.0.0.0"))
    return {"id": doc.get("_id", ""), "mac": _mac(flat), "serial": did.get("_SerialNumber", ""),
            "vendor": did.get("_Manufacturer", ""), "model": did.get("_ProductClass", ""),
            "last_inform": doc.get("_lastInform", ""), "ip": str(flat[wan]["v"]) if wan else "",
            "pppoe": str(flat[_first(flat, lambda x, v: x.endswith(".Username") and "PPP" in x)]["v"]) if _first(flat, lambda x, v: x.endswith(".Username") and "PPP" in x) else ""}


def find_devices(search="", limit=100):
    q = {}
    s = search.strip()
    if s:
        mac = re.sub(r"[^0-9A-Fa-f]", "", s).upper() if MAC_RE.match(s) else ""
        rx = {"$regex": re.escape(s), "$options": "i"}
        ors = [{"_id": rx}, {"_deviceId._SerialNumber": rx}]
        if mac:
            ors.append({"_id": {"$regex": mac[-6:], "$options": "i"}})
        q = {"$or": ors}
    r = _req("GET", "/devices", params={"query": json.dumps(q), "limit": str(limit)})
    docs = r.json()
    rows = [summary(d) for d in docs]
    if s and MAC_RE.match(s):    # the MAC is not in the id for every vendor: also filter on the parameter value
        want = re.sub(r"[^0-9A-Fa-f]", "", s).upper()
        all_docs = _req("GET", "/devices", params={"limit": "1000"}).json()
        have = {x["id"] for x in rows}
        rows += [x for x in map(summary, all_docs) if x["id"] not in have and re.sub(r"[^0-9A-F]", "", x["mac"]) == want]
    return rows


def get_device(did):
    r = _req("GET", "/devices", params={"query": json.dumps({"_id": did})})
    docs = r.json()
    if not docs:
        raise AcsError("Device not found in GenieACS")
    doc = docs[0]
    flat = flatten(doc)
    info = summary(doc)
    paths = discover(flat)
    info["paths"] = paths
    info["wifi"] = [{"ssid": w["ssid"], "pass": w["pass"], "name": w["name"]} for w in paths["wifi"]]
    return info


def task(did, body, wait=True):
    """Send a task. 200 = done now, 202 = queued until the device connects."""
    r = _req("POST", f"/devices/{quote(did, safe='')}/tasks", params={"connection_request": "", "timeout": "5000"} if wait else {},
             json=body, timeout=30)
    return "done" if r.status_code == 200 else "queued"


def set_params(did, pairs):
    return task(did, {"name": "setParameterValues", "parameterValues": [[k, v, "xsd:string"] for k, v in pairs]})


def reboot(did):
    return task(did, {"name": "reboot"})


def factory_reset(did):
    return task(did, {"name": "factoryReset"})


def refresh(did):
    return task(did, {"name": "refreshObject", "objectName": ""}, wait=True)
