"""Polling engine: runtime caches, alert state machines and background workers."""
import logging
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import mikrotik, olt as olt_mod, store
from .alerts import ALERTS
from .snmp import SnmpError
from .util import (geoip_many, human_bps, human_bytes, icmp_ping, is_private_ip, latency_many, resolve_many,
                   tcp_check)

log = logging.getLogger("ispmon.engine")

STATE = store.STATE
LOCK = threading.RLock()
STOP = threading.Event()
STARTED_AT = time.time()

pppoe_cache = {}      # router -> list[row]
router_status = {}    # router -> dict
iface_cache = {}      # router -> {"rows","updated","error"}
olt_cache = {}        # olt -> dict
host_state = {}       # host id -> dict
heartbeat = {}        # worker -> last loop timestamp
_prev_counters = {}   # (router, iface) -> (rx, tx, ts)
_iface_track = {}     # (router, iface) -> {"ema","stall","stalled"}
_onu_prev = {}
_trackers = {}
_locks = {k: threading.Lock() for k in ("pppoe", "iface", "hosts", "olt")}
ACTIVE_BPS, DEAD_BPS = 50 * 1024 * 8, 1024 * 8  # "was busy" / "is dead" thresholds (bits/s)


# ------------------------------------------------------------------- helpers
scope_panel = store.scope_panel


def settings(panel=None):
    p = panel if panel is not None else store.scoped_panel()
    return store.panel_settings(p) if p and p != "*" else STATE["settings"]


def confirm_cycles(panel=None):
    return max(1, int(settings(panel)["alerts"].get("confirm_cycles", 2)))


def mass_drop(panel=None):
    return max(2, int(settings(panel)["alerts"].get("mass_drop", 10)))


def transition(key, new_state, confirm=1):
    """Debounced state machine. Returns (old, new) once a change is confirmed.

    The first observation only sets the baseline, so restarting the service
    never produces a burst of false 'down' alerts.
    """
    t = _trackers.setdefault(key, {"state": None, "pending": None, "n": 0})
    if t["state"] is None:
        t["state"] = new_state
        return None
    if new_state == t["state"]:
        t["pending"], t["n"] = None, 0
        return None
    if t["pending"] != new_state:
        t["pending"], t["n"] = new_state, 1
    else:
        t["n"] += 1
    if t["n"] >= confirm:
        old, t["state"], t["pending"], t["n"] = t["state"], new_state, None, 0
        return old, new_state
    return None


def forget(prefix, keep=()):
    for k in [k for k in _trackers if k.startswith(prefix) and k not in keep]:
        _trackers.pop(k, None)


def _fmt_age(seconds):
    seconds = int(seconds)
    d, r = divmod(seconds, 86400)
    h, r = divmod(r, 3600)
    m = r // 60
    return (f"{d}d " if d else "") + (f"{h}h " if h else "") + f"{m}m"


def _run_parallel(fn, items, workers=8):
    out = {}
    if not items:
        return out
    with ThreadPoolExecutor(max_workers=min(workers, len(items))) as ex:
        futs = {ex.submit(fn, i): i for i in items}
        for f in as_completed(futs):
            try:
                out[futs[f]] = (True, f.result())
            except Exception as e:  # noqa: BLE001 - per-device isolation
                out[futs[f]] = (False, e)
    return out


def _err_text(e):
    s = str(e) or e.__class__.__name__
    return s[:200]


# ---------------------------------------------------------------------- PPPoE
def poll_pppoe():
    if not _locks["pppoe"].acquire(blocking=False):
        return
    try:
        routers = dict(STATE["routers"])
        results = _run_parallel(lambda n: mikrotik.fetch_router(routers[n]), list(routers))
        now = int(time.time())
        cc = confirm_cycles()
        stats_rows = []
        scope_panel("")
        for name in list(pppoe_cache):
            if name not in routers:
                pppoe_cache.pop(name, None)
                router_status.pop(name, None)
                forget(f"router:{name}")
                forget(f"pppoe:{name}:")
        for name, (ok, res) in results.items():
            scope_panel(store.object_panel("router", name))
            st = router_status.setdefault(name, {"fails": 0, "last_ok": 0})
            if not ok:
                st.update(reachable=False, error=_err_text(res), fails=st["fails"] + 1, updated=now)
                ch = transition(f"router:{name}", "DOWN", cc)
                if ch:
                    ALERTS.emit("router", "Router unreachable", {
                        "Router": name, "IP": routers[name]["ip"], "Error": st["error"]}, "critical")
                continue
            status, rows = res[0], res[1]
            perr = res[2] if len(res) > 2 else ""
            st.update(status, reachable=True, error="", pppoe_error=perr, fails=0, last_ok=now, updated=now)
            ch = transition(f"router:{name}", "UP", cc)
            if ch:
                ALERTS.emit("router", "Router recovered", {"Router": name, "IP": routers[name]["ip"]}, "ok")
            if rows is None:        # reachable, but PPPoE tables could not be read: keep last data
                continue
            pppoe_cache[name] = rows
            online = sum(r["status"] == "ONLINE" for r in rows)
            stats_rows.append((now, name, online, sum(r["status"] == "OFFLINE" for r in rows),
                               store.object_panel("router", name)))
            _pppoe_alerts(name, rows, cc)
        scope_panel("")
        if stats_rows:
            try:
                with store.db() as c:
                    c.executemany("INSERT INTO pppoe_stats(ts,router,online,offline,panel) VALUES (?,?,?,?,?)", stats_rows)
            except Exception:
                log.exception("pppoe_stats write failed")
    finally:
        scope_panel("")
        _locks["pppoe"].release()
        heartbeat["pppoe"] = time.time()


def _pppoe_alerts(router, rows, cc):
    downs, ups, keep = [], [], set()
    for r in rows:
        key = f"pppoe:{router}:{r['username']}"
        keep.add(key)
        if r["status"] == "DISABLED":
            _trackers.pop(key, None)  # administratively disabled: not an outage
            continue
        ch = transition(key, r["status"], cc)
        if ch:
            (downs if ch[1] == "OFFLINE" else ups).append(r)
    forget(f"pppoe:{router}:", keep)
    md = mass_drop()
    for group, title, level in ((downs, "PPPoE customer down", "critical"), (ups, "PPPoE customer recovered", "ok")):
        if not group:
            continue
        if len(group) >= md:
            names = ", ".join(r["username"] for r in group[:15]) + (" …" if len(group) > 15 else "")
            ALERTS.emit("pppoe", ("Mass PPPoE drop" if level == "critical" else "Mass PPPoE recovery"),
                        {"Router": router, "Users": len(group), "Names": names}, level)
        else:
            for r in group:
                ALERTS.emit("pppoe", title, {"User": r["username"], "Router": router, "IP": r["address"]}, level)


def pppoe_flat():
    rows = []
    for router, lst in list(pppoe_cache.items()):
        for r in lst:
            rows.append({**r, "router": router})
    return rows


# ------------------------------------------------------------------ interfaces
_last_iface_db = 0


NO_TRAFFIC_BPS = 200 * 1000      # below 200 Kbps is treated as no usable traffic
NO_TRAFFIC_SECS = 60              # must stay below threshold this long before marking down


def poll_ifaces():
    global _last_iface_db
    if not _locks["iface"].acquire(blocking=False):
        return
    try:
        routers = dict(STATE["routers"])
        for name in list(iface_cache):
            if name not in routers:
                iface_cache.pop(name, None)
                forget(f"iface:{name}:")
        results = _run_parallel(lambda n: mikrotik.fetch_interfaces_raw(routers[n]), list(routers))
        now = time.time()
        db_rows = []
        write_db = now - _last_iface_db >= 60
        muted = set(store.all_muted_ifaces())
        cc = confirm_cycles()
        for rname, (ok, res) in results.items():
            scope_panel(store.object_panel("router", rname))
            if not ok:
                old = iface_cache.get(rname, {"rows": []})
                iface_cache[rname] = {"rows": old["rows"], "updated": old.get("updated", 0), "error": _err_text(res)}
                continue
            rows, keep = [], set()
            for i in res:
                k = (rname, i["name"])
                prev = _prev_counters.get(k)
                rx_bps = tx_bps = None
                if prev and now > prev[2] and i["rx"] >= prev[0] and i["tx"] >= prev[1]:
                    dt = now - prev[2]
                    rx_bps, tx_bps = (i["rx"] - prev[0]) * 8 / dt, (i["tx"] - prev[1]) * 8 / dt
                _prev_counters[k] = (i["rx"], i["tx"], now)
                total_bps = (rx_bps or 0) + (tx_bps or 0) if rx_bps is not None else None
                track = _iface_track.setdefault(k, {"ema": 0.0, "stall": 0, "stalled": False,
                                                    "no_traffic_since": None, "traffic_down": False})
                if i["disabled"]:
                    state, label = "disabled", "Disabled"
                    track["no_traffic_since"] = None
                    track["traffic_down"] = False
                elif not i["running"]:
                    state, label = "down", "Link down"
                    track["no_traffic_since"] = None
                    track["traffic_down"] = False
                elif rx_bps is None:
                    state, label = "warn", "Calculating traffic…"
                elif i["rx"] == 0 and i["tx"] == 0:
                    # Never carried traffic; keep as warning unless we have a real rate sample.
                    state, label = "warn", "No traffic ever seen"
                    track["no_traffic_since"] = track["no_traffic_since"] or now
                elif total_bps < NO_TRAFFIC_BPS:
                    track["no_traffic_since"] = track["no_traffic_since"] or now
                    elapsed = now - track["no_traffic_since"]
                    if elapsed >= NO_TRAFFIC_SECS:
                        state, label = "down", f"No traffic (<200 Kbps for {int(elapsed)}s)"
                        track["traffic_down"] = True
                    else:
                        state, label = "warn", f"Low traffic ({human_bps(total_bps)})"
                else:
                    state, label = "up", "Up"
                    track["no_traffic_since"] = None
                    track["traffic_down"] = False
                util = None
                if i["speed"] and rx_bps is not None:
                    util = round(min(100.0, max(rx_bps, tx_bps) / (i["speed"] * 1e6) * 100), 2)
                is_muted = f"{rname}|{i['name']}" in muted
                rows.append({**i, "state": state, "status": label, "rx_bps": rx_bps, "tx_bps": tx_bps,
                             "util": util, "muted": is_muted})
                key = f"iface:{rname}:{i['name']}"
                keep.add(key)
                if write_db and state in ("up", "warn"):
                    db_rows.append((rname, i["name"], i["rx"], i["tx"], int(now),
                                    store.object_panel("router", rname)))
                if not is_muted:
                    _iface_alerts(rname, i, state, rx_bps, tx_bps, k, key, cc, total_bps)
            forget(f"iface:{rname}:", keep)
            iface_cache[rname] = {"rows": rows, "updated": int(now), "error": ""}
        scope_panel("")
        if write_db:
            _last_iface_db = now
            if db_rows:
                try:
                    with store.db() as c:
                        c.executemany("INSERT INTO iface_history(router,iface,rx,tx,timestamp,panel) VALUES (?,?,?,?,?,?)", db_rows)
                except Exception:
                    log.exception("iface_history write failed")
    finally:
        scope_panel("")
        _locks["iface"].release()
        heartbeat["iface"] = time.time()


def _iface_alerts(router, i, state, rx_bps, tx_bps, k, key, cc, total_bps=None):
    if state == "disabled":
        _trackers.pop(key, None)
        _iface_track.pop(k, None)
        return
    # 60 s below 200 Kbps -> treat as down immediately (no extra confirm cycles needed)
    force_down = state == "down" and bool(_iface_track.get(k, {}).get("traffic_down"))
    was_down = _trackers.get(key, {}).get("state") == "DOWN"
    ch = transition(key, "DOWN" if state == "down" else "UP", 1 if (force_down or was_down) else cc)
    label = f"{i['name']}" + (f" ({i['comment']})" if i.get("comment") else "")
    if ch:
        if ch[1] == "DOWN":
            title = "No traffic on interface" if force_down else "Interface down"
            fields = {"Router": router, "Interface": label}
            if force_down:
                fields["Reason"] = "Under 200 Kbps for 60 seconds"
                fields["Rate"] = human_bps(total_bps or 0)
            ALERTS.emit("iface", title, fields, "critical")
        else:
            title = "Interface traffic recovered" if _trackers.get(key, {}).get("was_traffic_down") else "Interface recovered"
            ALERTS.emit("iface", title, {"Router": router, "Interface": label}, "ok")
        _trackers.setdefault(key, {})["was_traffic_down"] = force_down
    if state == "down" or rx_bps is None or force_down:
        return
    total = total_bps if total_bps is not None else (rx_bps or 0) + (tx_bps or 0)
    t = _iface_track.setdefault(k, {"ema": 0.0, "stall": 0, "stalled": False})
    if t["stalled"]:
        if total >= NO_TRAFFIC_BPS:
            t.update(stalled=False, stall=0)
            ALERTS.emit("iface", "Traffic recovered", {"Router": router, "Interface": label,
                                                         "Rate": human_bps(total)}, "ok")
        return
    if t["ema"] >= ACTIVE_BPS and total < DEAD_BPS:
        t["stall"] += 1
        if t["stall"] >= cc:
            t["stalled"] = True
            ALERTS.emit("iface", "Traffic stopped",
                        {"Router": router, "Interface": label, "Was": human_bps(t["ema"]), "Now": human_bps(total)},
                        "warning")
    else:
        t["stall"] = 0
        t["ema"] = t["ema"] * 0.7 + total * 0.3 if t["ema"] else total


# ----------------------------------------------------------------------- hosts
_last_host_db = 0


VIA_ERROR = object()      # sentinel: the router used for the check could not be reached
SERVER = ""               # source name for "checked from this server"


def host_sources(h):
    """Where a host is checked from: [''] = this server, otherwise MikroTik names. TCP is always local."""
    if h.get("type") == "tcp":
        return [SERVER]
    v = h.get("vias")
    if v is None:
        v = [h["via"]] if h.get("via") else [SERVER]
    out = []
    for x in v:
        if x not in out:
            out.append(x)
    return out or [SERVER]


def check_host(h):
    if h.get("type") == "tcp" and h.get("port"):
        return tcp_check(h["ip"], h["port"], 2.0)
    return icmp_ping(h["ip"], 2.0)


def _check_via_routers(items, errors):
    """items: [{'id','ip','via'}]. Ping from each MikroTik (one API session per router).
    -> {(host_id, router): ms | None | VIA_ERROR}"""
    res, by_router = {}, {}
    for h in items:
        by_router.setdefault(h["via"], []).append(h)
    for rname, hs in by_router.items():
        info = STATE["routers"].get(rname)
        try:
            if not info:
                raise LookupError("Router was removed")
            r = mikrotik.ping_from_router(info, sorted({h["ip"] for h in hs}))
            for h in hs:
                res[(h["id"], rname)] = r.get(h["ip"])
        except Exception as e:  # noqa: BLE001
            errors[rname] = f"Router {rname}: {_err_text(e)}"
            for h in hs:
                res[(h["id"], rname)] = VIA_ERROR
    return res


def _run_checks(hosts):
    """-> ({(host_id, source): result}, {router: error})"""
    errs, out = {}, {}
    via_items = [{"id": h["id"], "ip": h["ip"], "via": src} for h in hosts for src in host_sources(h) if src]
    out.update(_check_via_routers(via_items, errs))
    local = [h for h in hosts if SERVER in host_sources(h)]
    if local:
        with ThreadPoolExecutor(max_workers=min(30, len(local))) as ex:
            futs = {ex.submit(check_host, h): h for h in local}
            for f in as_completed(futs):
                try:
                    out[(futs[f]["id"], SERVER)] = f.result()
                except Exception:
                    out[(futs[f]["id"], SERVER)] = None
    return out, errs


def _new_state(now):
    return {"hist": deque(maxlen=60), "since": now, "status": "PENDING", "src": {}}


def _apply_results(h, results, errs, now):
    """Store per-source results, derive the overall host state. -> list of (source, latency) to persist."""
    st = host_state.setdefault(h["id"], _new_state(now))
    st.setdefault("src", {})
    rows = []
    for src in host_sources(h):
        r = results.get((h["id"], src))
        ss = st["src"].setdefault(src, {"hist": deque(maxlen=60), "status": "PENDING", "latency": None, "error": ""})
        ss["checked"] = int(now)
        if r is VIA_ERROR:                 # router unreachable: unknown, never "offline"
            ss["error"] = errs.get(src, "Router unreachable")
            continue
        ss["error"] = ""
        ss["latency"] = r
        ss["status"] = "ONLINE" if r is not None else "OFFLINE"
        ss["hist"].append(r)
        rows.append((src, r))
    known = [ss for k, ss in st["src"].items() if k in host_sources(h) and ss["status"] != "PENDING" and not ss["error"]]
    errors = [ss["error"] for k, ss in st["src"].items() if k in host_sources(h) and ss["error"]]
    st["error"] = errors[0] if errors and not known else ""
    st["checked"] = int(now)
    if not known:
        return rows, None
    online = [ss["latency"] for ss in known if ss["status"] == "ONLINE"]
    new = "ONLINE" if online else "OFFLINE"
    lat = min(online) if online else None
    if st["status"] != new:
        st["since"] = now
    st.update(status=new, latency=lat)
    st["hist"].append(lat)
    return rows, (new, lat)


def poll_hosts():
    global _last_host_db
    if not _locks["hosts"].acquire(blocking=False):
        return
    try:
        hosts = [dict(h) for h in STATE["hosts"] if h.get("enabled", True)]
        ids = {h["id"] for h in STATE["hosts"]}
        for hid in list(host_state):
            if hid not in ids:
                host_state.pop(hid, None)
                forget(f"host:{hid}")
        results, errs = _run_checks(hosts)
        now = time.time()
        cc = confirm_cycles()
        write_db = now - _last_host_db >= 60
        db_rows = []
        for h in hosts:
            rows, overall = _apply_results(h, results, errs, now)
            if write_db:
                db_rows += [(int(now), h["id"], lat, src, h.get("panel") or store.DEFAULT_PANEL_ID)
                            for src, lat in rows]
            if not overall:
                continue
            new, lat = overall
            ch = transition(f"host:{h['id']}", new, cc)
            st = host_state[h["id"]]
            if ch and ch[1] == "OFFLINE":
                f = {"Host": h["name"], "IP": h["ip"], "Check": h.get("type", "icmp").upper()}
                srcs = [x for x in host_sources(h) if x]
                if srcs:
                    f["Pinged from"] = ", ".join(srcs)
                ALERTS.emit("host", "Host unreachable", f, "critical")
            elif ch:
                ALERTS.emit("host", "Host recovered", {"Host": h["name"], "IP": h["ip"],
                                                       "Latency": f"{lat} ms" if lat is not None else "-"}, "ok")
        if write_db:
            _last_host_db = now
            if db_rows:
                try:
                    with store.db() as c:
                        c.executemany("INSERT INTO host_history(ts,host_id,latency,src,panel) VALUES (?,?,?,?,?)", db_rows)
                except Exception:
                    log.exception("host_history write failed")
    finally:
        _locks["hosts"].release()
        heartbeat["hosts"] = time.time()


def _loss(hist):
    return round(100 * sum(1 for x in hist if x is None) / len(hist), 1) if hist else None


def hosts_view():
    rows = []
    for h in list(STATE["hosts"]):
        st = host_state.get(h["id"], {})
        hist = list(st.get("hist", []))
        srcs = []
        for src in host_sources(h):
            ss = (st.get("src") or {}).get(src, {})
            sh = list(ss.get("hist", []))
            srcs.append({"src": src, "label": src or "This server", "status": ss.get("status", "PENDING"),
                         "latency": ss.get("latency"), "loss": _loss(sh), "spark": sh[-30:], "error": ss.get("error", "")})
        rows.append({**h, "vias": [x for x in host_sources(h) if x],
                     "status": st.get("status", "PENDING") if h.get("enabled", True) else "PAUSED",
                     "latency": st.get("latency"), "checked": st.get("checked"),
                     "since": st.get("since"), "loss": _loss(hist), "spark": hist[-30:],
                     "error": st.get("error", ""), "sources": srcs})
    return rows


def check_host_now(hid):
    h = next((x for x in STATE["hosts"] if x["id"] == hid), None)
    if not h:
        return
    h = dict(h)

    def _w():
        res, errs = _run_checks([h])
        _apply_results(h, res, errs, time.time())
    threading.Thread(target=_w, daemon=True).start()


# ------------------------------------------------------------------------- OLT
def _pppoe_rows(panel=None):
    """PPPoE rows of this panel's routers only (all panels when panel is '*' / None)."""
    rows = pppoe_flat()
    if not panel or panel == "*":
        return rows
    return [r for r in rows if store.object_panel("router", r["router"]) == panel]


def _pppoe_index(panel=None):
    """username (lower case) -> PPPoE row, within the panel."""
    idx = {}
    for r in _pppoe_rows(panel):
        idx.setdefault(r["username"].lower(), r)
    return idx


def _caller_index(panel=None):
    """MAC -> PPPoE row, from the PPPoE caller-id (the customer's router MAC), within the panel."""
    idx = {}
    for r in _pppoe_rows(panel):
        m = olt_mod.norm_mac(r.get("caller_id") or "")
        if m:
            idx.setdefault(m, r)
    return idx


def _comment_index(panel=None):
    """PPPoE comment (customer name, lower case) -> PPPoE row, only for unambiguous comments."""
    idx = {}
    for r in _pppoe_rows(panel):
        c = (r.get("comment") or "").strip().lower()
        if len(c) >= 3:
            idx[c] = idx.get(c) or []
            if r not in idx[c]:
                idx[c].append(r)
    return {k: v[0] for k, v in idx.items() if len(v) == 1}


def _onu_link(o, rec, pp, cidx, cmidx=None):
    """-> (username, customer, how). Saved details win; otherwise the link is found from real data:
    MACs the OLT learned behind the ONU = PPPoE caller-id (BDCOM FDB / C-Data user MAC table),
    the ONU MAC = caller-id, or the OLT's ONU description equal to a PPPoE username / customer name.
    The PPPoE customer name (comment) is synced into the ONU row automatically. Nothing is guessed."""
    user, cust = rec.get("username", ""), rec.get("customer", "")
    how = ""
    matched = pp.get(user.lower()) if user else None
    if not user:
        macs = list(o.get("user_macs") or []) + ([o["mac"]] if o.get("mac") else [])
        n_learned = len(o.get("user_macs") or [])
        for i, m in enumerate(macs):
            r = cidx.get(m)
            if r:
                user, matched = r["username"], r
                how = "MAC match" if i < n_learned else "ONU MAC match"
                break
        desc = (o.get("desc") or "").strip()
        if not user and desc:
            if desc.lower() in pp:
                user, matched, how = pp[desc.lower()]["username"], pp[desc.lower()], "OLT description"
            elif cmidx and desc.lower() in cmidx:
                user, matched, how = cmidx[desc.lower()]["username"], cmidx[desc.lower()], "OLT description"
        if not user and matched is None and o.get("mac"):
            matched = cidx.get(o["mac"])
    if not cust:
        cust = ((matched or {}).get("comment") or "").strip() or (o.get("desc") or "").strip()
        if cust:
            how = how or ("PPPoE comment" if matched and (matched.get("comment") or "").strip() else "OLT description")
    return user, cust, how if (not rec.get("username") or not rec.get("customer")) else ""


def onu_label(olt_name, o):
    """Customer name for an ONU (saved or auto-matched; falls back to the ONU label)."""
    panel = store.object_panel("olt", olt_name)
    rec = STATE["onus"].get(f"{olt_name}|{o['key']}") or {}
    _, cust, _ = _onu_link(o, rec, _pppoe_index(panel), _caller_index(panel), _comment_index(panel))
    return cust or rec.get("customer") or o["key"]


def onu_list(olt_name):
    """Cached ONUs merged with what the operator saved (customer, MAC, note, PPPoE username) and the live
    PPPoE session of that username. Missing links are filled from MikroTik / OLT data (marked `auto`)."""
    panel = store.object_panel("olt", olt_name)
    pp, cidx, cmidx = _pppoe_index(panel), _caller_index(panel), _comment_index(panel)
    out = []
    for o in (olt_cache.get(olt_name) or {}).get("onus", []):
        rec = STATE["onus"].get(f"{olt_name}|{o['key']}") or {}
        user, cust, how = _onu_link(o, rec, pp, cidx, cmidx)
        s = pp.get(user.lower()) if user else None
        out.append({**o, "customer": cust, "note": rec.get("note", ""), "username": user, "auto": how,
                    "mac_saved": rec.get("mac", ""), "mac_shown": rec.get("mac") or o.get("mac", ""),
                    "user_macs": o.get("user_macs") or [],
                    "rx_level": olt_mod.rx_level(o.get("rx")),
                    "pppoe": {"router": s["router"], "status": s["status"], "address": s.get("address", ""),
                              "uptime": s.get("uptime", ""), "profile": s.get("profile", "")} if s else None})
    return out


def link_suggestions(olt_name, max_gap=8):
    """Probable ONU <-> PPPoE links for ONUs that have no link yet: the customer's ONT/router often dials PPPoE
    itself, so its MAC (caller-id) is the ONU MAC plus a few. Only unique pairs are offered, and the operator
    confirms each one - nothing is saved automatically."""
    panel = store.object_panel("olt", olt_name)
    pp, cidx, cmidx = _pppoe_index(panel), _caller_index(panel), _comment_index(panel)
    linked = set()
    for name, c in list(olt_cache.items()):
        if store.object_panel("olt", name) != panel:
            continue
        for o in c.get("onus", []):
            rec = STATE["onus"].get(f"{name}|{o['key']}") or {}
            u, _, _ = _onu_link(o, rec, pp, cidx, cmidx)
            if u:
                linked.add(u.lower())
    users = []
    for r in _pppoe_rows(panel):
        m = olt_mod.norm_mac(r.get("caller_id") or "")
        if m and r["username"].lower() not in linked:
            users.append((int(m.replace(":", ""), 16), r))
    cand = {}
    for o in (olt_cache.get(olt_name) or {}).get("onus", []):
        rec = STATE["onus"].get(f"{olt_name}|{o['key']}") or {}
        if rec.get("username") or not o.get("mac") or _onu_link(o, rec, pp, cidx, cmidx)[0]:
            continue
        om = int(o["mac"].replace(":", ""), 16)
        hits = [(abs(um - om), r) for um, r in users if um != om and um >> 8 == om >> 8 and abs(um - om) <= max_gap]
        if hits:
            cand[o["key"]] = (o, hits)
    users_count = {}
    for _, hits in cand.values():
        for _, r in hits:
            users_count[r["username"].lower()] = users_count.get(r["username"].lower(), 0) + 1
    out = []
    for key, (o, hits) in cand.items():
        if len(hits) != 1 or users_count[hits[0][1]["username"].lower()] != 1:
            continue
        gap, r = hits[0]
        out.append({"key": key, "port": o.get("port", ""), "mac": o["mac"], "username": r["username"], "caller_id": r.get("caller_id", ""),
                    "router": r.get("router", ""), "status": r.get("status", ""), "comment": r.get("comment", ""), "gap": gap})
    out.sort(key=lambda x: olt_mod.nat(x["key"]))
    return out


def onu_by_username(panel=None):
    """lower-case PPPoE username -> ONU details (OLT, port, status, power, customer ...).
    Auto-matched links use only PPPoE rows of the same panel, so nothing leaks between panels."""
    panel = panel or "*"
    out = {}
    pp, cidx, cmidx = _pppoe_index(panel), _caller_index(panel), _comment_index(panel)
    for olt_name, c in list(olt_cache.items()):
        if panel != "*" and store.object_panel("olt", olt_name) != panel:
            continue
        for o in c.get("onus", []):
            rec = STATE["onus"].get(f"{olt_name}|{o['key']}") or {}
            user, cust, _ = _onu_link(o, rec, pp, cidx, cmidx)
            if not user:
                continue
            out.setdefault(user.lower(), {"olt": olt_name, "key": o["key"], "customer": cust, "mac": rec.get("mac") or o.get("mac", ""),
                                          "status": o.get("status", "UNKNOWN"), "rx": o.get("rx"), "tx": o.get("tx"),
                                          "dist": o.get("dist"), "port": o.get("port", ""), "note": rec.get("note", "")})
    return out


def _onu_alerts(olt_name, onus, cc):
    panel = store.object_panel("olt", olt_name)
    pp, cidx, cmidx = _pppoe_index(panel), _caller_index(panel), _comment_index(panel)
    linked = {}
    for o in onus:
        rec = STATE["onus"].get(f"{olt_name}|{o['key']}") or {}
        linked[o["key"]] = (rec, *_onu_link(o, rec, pp, cidx, cmidx))
    downs, ups, keep = [], [], set()
    for o in onus:
        key = f"onu:{olt_name}:{o['key']}"
        keep.add(key)
        ch = transition(key, o["status"], cc)
        if ch:
            (downs if ch[1] == "OFFLINE" else ups).append(o)
    forget(f"onu:{olt_name}:", keep)
    md = mass_drop()
    for group, level, one, many in ((downs, "critical", "ONU offline", "Mass ONU drop"),
                                    (ups, "ok", "ONU recovered", "Mass ONU recovery")):
        if not group:
            continue
        if len(group) >= md:
            names = ", ".join(linked[o["key"]][2] or linked[o["key"]][1].get("customer") or onu_label(olt_name, o)
                              for o in group[:15]) + (" …" if len(group) > 15 else "")
            ALERTS.emit("olt", many, {"OLT": olt_name, "ONUs": len(group), "Names": names}, level)
        else:
            for o in group:
                rec, user, cust, _ = linked[o["key"]]
                f = {"OLT": olt_name, "ONU": o["key"]}
                if cust or rec.get("customer"):
                    f["Customer"] = cust or rec["customer"]
                if user or rec.get("username"):
                    f["PPPoE user"] = user or rec["username"]
                if rec.get("mac") or o.get("mac"):
                    f["MAC"] = rec.get("mac") or o.get("mac")
                if o.get("rx") is not None:
                    f["Rx power"] = f"{o['rx']} dBm"
                if o.get("tx") is not None:
                    f["Tx power"] = f"{o['tx']} dBm"
                ALERTS.emit("olt", one, f, level)


def poll_olts():
    if not _locks["olt"].acquire(blocking=False):
        return
    try:
        olts = dict(STATE["olts"])
        for n in list(olt_cache):
            if n not in olts:
                olt_cache.pop(n, None)
                forget(f"olt:{n}")
                forget(f"oltport:{n}:")
                forget(f"onu:{n}:")
        results = _run_parallel(lambda n: olt_mod.poll(olts[n]), list(olts), 4)
        cc = confirm_cycles()
        for name, (ok, res) in results.items():
            scope_panel(store.object_panel("olt", name))
            now = int(time.time())
            if not ok:
                no_pon = "no PON" in str(res)   # answers SNMP, just no PON ports: config problem, not an outage
                olt_cache[name] = {"reachable": no_pon, "error": _err_text(res), "rows": [], "onus": [], "updated": now,
                                   "sysname": "", "uptime_s": 0, "warnings": []}
                ch = transition(f"olt:{name}", "UP" if no_pon else "DOWN", cc)
                if ch and ch[1] == "DOWN":
                    ALERTS.emit("olt", "OLT unreachable", {"OLT": name, "IP": olts[name]["ip"],
                                                           "Error": _err_text(res)}, "critical")
                continue
            olt_cache[name] = {"reachable": True, "error": "", "rows": res["rows"], "onus": res.get("onus", []),
                               "updated": now, "sysname": res["sysname"], "uptime_s": res["uptime_s"],
                               "warnings": res.get("warnings", [])}
            _onu_alerts(name, res.get("onus", []), cc)
            if transition(f"olt:{name}", "UP", cc):
                ALERTS.emit("olt", "OLT recovered", {"OLT": name, "IP": olts[name]["ip"]}, "ok")
            for r in res["rows"]:
                pk = f"oltport:{name}:{r['port']}"
                ch = transition(pk, "DOWN" if r["status"] == "DOWN" else "UP", cc)
                if ch:
                    ALERTS.emit("olt", "PON port down" if ch[1] == "DOWN" else "PON port recovered",
                                {"OLT": name, "Port": r["port"]}, "critical" if ch[1] == "DOWN" else "ok")
                ok_key = (name, r["port"])
                prev = _onu_prev.get(ok_key)
                if prev is not None and r["offline"] - prev >= mass_drop():
                    ALERTS.emit("olt", "ONU drop on PON port",
                                {"OLT": name, "Port": r["port"], "Newly offline": r["offline"] - prev,
                                 "Offline now": f"{r['offline']} / {r['total']}"}, "warning")
                _onu_prev[ok_key] = r["offline"]
    finally:
        scope_panel("")
        _locks["olt"].release()
        heartbeat["olt"] = time.time()


def _build_sites(agg, limit=100, private=False):
    """{remote_ip: {up, down, proto, ports, up_b, down_b}} -> rows with hostname, country and latency.
    private=True keeps private addresses too (interface torch: a VLAN can carry private traffic)."""
    agg = {ip: a for ip, a in agg.items() if ip and (private or not is_private_ip(ip))}
    ordered = sorted(agg.items(), key=lambda kv: kv[1]["up"] + kv[1]["down"] + (kv[1]["up_b"] + kv[1]["down_b"]) / 1e9,
                     reverse=True)[:limit]
    ips = [ip for ip, _ in ordered if not is_private_ip(ip)]
    names = resolve_many(ips) if ips else {}
    geo = geoip_many(ips) if ips else {}
    lat = latency_many(ips[:30]) if ips else {}
    sites = []
    for ip, a in ordered:
        priv = is_private_ip(ip)
        sites.append({
            "ip": ip, "hostname": names.get(ip, "—"), "country": "Private network" if priv else geo.get(ip, "—"),
            "latency": lat.get(ip, "—"),
            "proto": (a["proto"] or "ip").upper(), "ports": ",".join(sorted(a["ports"])[:3]) or "—",
            "up_bps": a["up"], "down_bps": a["down"], "total_bps": a["up"] + a["down"],
            "total_bytes": human_bytes(a["up_b"] + a["down_b"]) if (a["up_b"] or a["down_b"]) else "",
        })
    return sites


def torch_iface(router, name):
    """Torch one interface (WAN, VLAN, bridge...): who the traffic goes to and comes from."""
    info = STATE["routers"].get(router)
    ent = next((r for r in iface_cache.get(router, {}).get("rows", []) if r["name"] == name), None)
    if not info or not ent:
        raise LookupError("Interface not found")
    if ent.get("state") == "down":
        raise LookupError("Interface is down")
    flows, own = mikrotik.torch_with_own(info, name, duration=3)
    agg = {}

    def add(remote, up=0.0, down=0.0, proto="", port=""):
        a = agg.setdefault(remote, {"up": 0.0, "down": 0.0, "proto": proto, "ports": set(), "up_b": 0, "down_b": 0})
        a["up"] += up
        a["down"] += down
        if port:
            a["ports"].add(str(port))
        if proto and not a["proto"]:
            a["proto"] = proto

    for f in flows:
        src, dst = f["src"], f["dst"]
        if src in own and dst not in own:
            add(dst, up=f["bps"], proto=f["proto"], port=f["dport"])
        elif dst in own and src not in own:
            add(src, down=f["bps"], proto=f["proto"], port=f["sport"])
        elif is_private_ip(src) and not is_private_ip(dst):
            add(dst, up=f["bps"], proto=f["proto"], port=f["dport"])
        elif is_private_ip(dst) and not is_private_ip(src):
            add(src, down=f["bps"], proto=f["proto"], port=f["sport"])
        elif dst not in own:       # both public, both private or unknown direction: list the destination
            add(dst, up=f["bps"], proto=f["proto"], port=f["dport"])
    sites = _build_sites(agg, private=True)
    out = {"interface": name, "router": router, "total_up_bps": sum(s["up_bps"] for s in sites),
           "total_down_bps": sum(s["down_bps"] for s in sites), "sites": sites, "raw_items": len(flows)}
    if not sites:   # show what torch did return so an empty table can be understood
        out["sample"] = [f"{f['src']} → {f['dst']} {f['proto']} {f['dport']}" for f in flows[:5]]
    return out


# --------------------------------------------------------------- customer torch
_torch_prev = {}


def torch_user(router, username):
    info = STATE["routers"].get(router)
    if not info:
        raise LookupError("Router not found")
    row = next((r for r in pppoe_cache.get(router, []) if r["username"] == username), None)
    if not row or row["status"] != "ONLINE":
        raise LookupError("User is offline")
    user_ip = row["address"]
    iface = row.get("interface") or f"<pppoe-{username}>"

    ping_res = {}
    t = threading.Thread(target=lambda: ping_res.setdefault("v", icmp_ping(user_ip, 2.0)), daemon=True)
    t.start()

    now = time.time()
    prev = _torch_prev.get((router, username))
    method, error, agg, raw_flows = "torch", "", {}, []

    def add_to(bucket, remote, up=0.0, down=0.0, proto="", port="", up_b=0, down_b=0):
        if not remote or remote == user_ip:
            return
        a = bucket.setdefault(remote, {"up": 0.0, "down": 0.0, "proto": proto, "ports": set(), "up_b": 0, "down_b": 0})
        a["up"] += float(up or 0)
        a["down"] += float(down or 0)
        a["up_b"] += int(up_b or 0)
        a["down_b"] += int(down_b or 0)
        if port:
            a["ports"].add(str(port))
        if proto and not a["proto"]:
            a["proto"] = proto

    # 1) RouterOS torch on the customer's PPPoE interface
    try:
        raw_flows = mikrotik.torch(info, iface, duration=3)
        for f in raw_flows:
            src, dst = f.get("src", ""), f.get("dst", "")
            bps = float(f.get("bps") or 0)
            proto, sport, dport = f.get("proto", ""), f.get("sport", ""), f.get("dport", "")
            if src == user_ip:
                add_to(agg, dst, up=bps, proto=proto, port=dport)
            elif dst == user_ip:
                add_to(agg, src, down=bps, proto=proto, port=sport)
            elif is_private_ip(src) and not is_private_ip(dst):   # customer with a routed subnet/NAT
                add_to(agg, dst, up=bps, proto=proto, port=dport)
            elif is_private_ip(dst) and not is_private_ip(src):
                add_to(agg, src, down=bps, proto=proto, port=sport)
    except Exception as e:  # noqa: BLE001
        error = _err_text(e)

    torch_ok = any(a["up"] > 0 or a["down"] > 0 for a in agg.values())
    ct_agg = {}
    raw_ct = 0

    # 2) Connection tracking: used when torch was refused OR returned an empty/zero-rate sample
    if not torch_ok:
        try:
            flows = mikrotik.conntrack_flows(info, user_ip)
            raw_ct = len(flows)
            for f in flows:
                src, dst = f.get("src", ""), f.get("dst", "")
                proto, sport, dport = f.get("proto", ""), f.get("sport", ""), f.get("dport", "")
                up_bps, down_bps = float(f.get("up_bps") or 0), float(f.get("down_bps") or 0)
                up_b, down_b = int(f.get("up_bytes") or 0), int(f.get("down_bytes") or 0)
                if f.get("peer_is_dst", True):
                    add_to(ct_agg, dst, up=up_bps, down=down_bps, proto=proto, port=dport, up_b=up_b, down_b=down_b)
                else:
                    add_to(ct_agg, src, up=up_bps, down=down_bps, proto=proto, port=sport, up_b=up_b, down_b=down_b)
            if prev and now - prev[1] > 0.2:
                dt = now - prev[1]
                for ip, a in ct_agg.items():
                    pb = prev[0].get(ip)
                    if pb and (a["up_b"] > pb[0] or a["down_b"] > pb[1]):
                        if not a["up"]:
                            a["up"] = max(0, a["up_b"] - pb[0]) * 8 / dt
                        if not a["down"]:
                            a["down"] = max(0, a["down_b"] - pb[1]) * 8 / dt
            if ct_agg:
                agg, raw_flows, method = ct_agg, flows, "connection-tracking"
        except Exception as e2:  # noqa: BLE001
            error += (" | " if error else "") + f"conntrack: {_err_text(e2)}"

    # 3) Interface counters guarantee real upload/download totals even if per-flow data is unavailable
    iface_up = iface_down = 0.0
    try:
        tr = mikrotik.iface_traffic(info, iface)
        if tr["rx_bps"] or tr["tx_bps"]:
            iface_up, iface_down = tr["rx_bps"], tr["tx_bps"]
        elif prev and now - prev[2] > 0.2 and (tr["rx_b"] >= prev[3] or tr["tx_b"] >= prev[4]):
            dt = now - prev[2]
            iface_up = max(0, tr["rx_b"] - prev[3]) * 8 / dt
            iface_down = max(0, tr["tx_b"] - prev[4]) * 8 / dt
        _torch_prev[(router, username)] = (
            {ip: (a["up_b"], a["down_b"]) for ip, a in (ct_agg or agg).items()},
            now, tr["rx_b"], tr["tx_b"])
    except Exception as e3:  # noqa: BLE001
        error += (" | " if error else "") + f"counters: {_err_text(e3)}"

    sites = _build_sites(agg, private=True)
    total_up = sum(s["up_bps"] for s in sites)
    total_down = sum(s["down_bps"] for s in sites)
    if not total_up and not total_down and (iface_up or iface_down):
        total_up, total_down = iface_up, iface_down
        if not sites:
            method = "interface-counters"
    t.join(timeout=3)
    pv = ping_res.get("v")

    out = {
        "user_ip": user_ip, "ping": "Timeout" if pv is None else f"{pv:.1f} ms", "ping_ms": pv,
        "caller_id": row.get("caller_id", ""), "uptime": row.get("uptime", ""), "profile": row.get("profile", ""),
        "total_up_bps": total_up, "total_down_bps": total_down,
        "sites": sites,
        "debug": {"method": method, "raw_items": raw_ct or len(raw_flows), "unique_sites": len(agg),
                  "interface": iface, "error": error,
                  "iface_up_bps": iface_up, "iface_down_bps": iface_down},
    }
    if not sites and raw_flows:
        out["sample"] = [f"{f.get('src')} → {f.get('dst')} {f.get('proto')}" for f in raw_flows[:5]]
    return out


# --------------------------------------------------------------------- summary
def summary(allowed=None, panel=None, full=None):
    """Dashboard numbers. allowed = set of router names for a router-limited user (None = everything).
    panel = owning tenant panel ('*' = all). full = include panel hosts/OLTs (master or unrestricted)."""
    panel = panel or "*"
    if full is None:
        full = allowed is None
    flat = [r for r in pppoe_flat()
            if (allowed is None or r["router"] in allowed)
            and (panel == "*" or (STATE.get("routers", {}).get(r["router"], {}) or {}).get("panel") == panel)]
    pp = {"total": len(flat), "online": sum(r["status"] == "ONLINE" for r in flat),
          "offline": sum(r["status"] == "OFFLINE" for r in flat),
          "disabled": sum(r["status"] == "DISABLED" for r in flat)}
    problems, rlist = [], []
    for name, info in STATE["routers"].items():
        if panel != "*" and info.get("panel") != panel:
            continue
        if allowed is not None and name not in allowed:
            continue
        st = router_status.get(name, {})
        rows = pppoe_cache.get(name, [])
        rlist.append({"name": name, "ip": info["ip"], "reachable": st.get("reachable"), "error": st.get("error", ""),
                      "cpu_load": st.get("cpu_load"), "mem_used_pct": st.get("mem_used_pct"),
                      "pppoe_error": st.get("pppoe_error", ""), "uptime": st.get("uptime", ""), "version": st.get("version", ""),
                      "online": sum(r["status"] == "ONLINE" for r in rows),
                      "offline": sum(r["status"] == "OFFLINE" for r in rows)})
        if st.get("reachable") is False:
            problems.append({"level": "critical", "category": "router", "title": f"Router {name} unreachable",
                             "detail": st.get("error", "")})
        elif st.get("pppoe_error"):
            problems.append({"level": "warning", "category": "router", "title": f"Router {name}: cannot read PPPoE users",
                             "detail": st["pppoe_error"]})
    ifs = [{**r, "router": rn} for rn, c in iface_cache.items() for r in c["rows"]
           if (allowed is None or rn in allowed)
           and (panel == "*" or (STATE.get("routers", {}).get(rn, {}) or {}).get("panel") == panel)]
    down = [r for r in ifs if r["state"] == "down" and not r["muted"]]
    for r in down[:20]:
        problems.append({"level": "critical", "category": "iface", "title": f"{r['router']} · {r['name']} link down",
                         "detail": r.get("comment", "")})
    top = sorted((r for r in ifs if r.get("rx_bps") is not None),
                 key=lambda r: (r["rx_bps"] or 0) + (r["tx_bps"] or 0), reverse=True)[:6]
    hv = [h for h in hosts_view() if panel == "*" or h.get("panel") == panel] if full else []
    for h in hv:
        if h["status"] == "OFFLINE":
            problems.append({"level": "critical", "category": "host", "title": f"Host {h['name']} unreachable",
                             "detail": h["ip"]})
    lats = [h["latency"] for h in hv if h["status"] == "ONLINE" and h["latency"] is not None]
    onu_t = onu_o = ports_down = olts_ok = 0
    for n, c in (olt_cache.items() if full else []):
        if panel != "*" and (STATE.get("olts", {}).get(n, {}) or {}).get("panel") != panel:
            continue
        if c["reachable"]:
            olts_ok += 1
        else:
            problems.append({"level": "critical", "category": "olt", "title": f"OLT {n} unreachable",
                             "detail": c["error"]})
        for r in c["rows"]:
            onu_t += r["total"]
            onu_o += r["offline"]
            if r["status"] == "DOWN":
                ports_down += 1
                problems.append({"level": "critical", "category": "olt", "title": f"{n} · {r['port']} down", "detail": ""})
    return {
        "time": int(time.time()), "pppoe": pp, "scoped": allowed is not None,
        "routers": {"total": len(rlist), "up": sum(1 for r in rlist if r["reachable"]),
                    "down": sum(1 for r in rlist if r["reachable"] is False), "list": rlist},
        "interfaces": {"total": len(ifs), "up": sum(r["state"] in ("up", "warn") for r in ifs), "down": len(down),
                       "top": [{"router": r["router"], "name": r["name"], "rx_bps": r["rx_bps"], "tx_bps": r["tx_bps"],
                                "util": r["util"], "speed": r["speed"]} for r in top]},
        "hosts": {"total": len(hv), "up": sum(h["status"] == "ONLINE" for h in hv),
                  "down": sum(h["status"] == "OFFLINE" for h in hv),
                  "avg_latency": round(sum(lats) / len(lats), 1) if lats else None},
        "olt": {"total": (len(STATE["olts"]) if panel == "*" else
                          sum(1 for o in STATE["olts"].values() if o.get("panel") == panel)) if full else 0,
                "reachable": olts_ok, "ports_down": ports_down,
                "onu_total": onu_t, "onu_offline": onu_o},
        "problems": problems[:50],
    }


# --------------------------------------------------------------------- workers
def _loop(name, fn, interval_key, first_delay=0.0):
    def run():
        if STOP.wait(first_delay):
            return
        while not STOP.is_set():
            try:
                fn()
            except Exception:
                log.exception("worker %s failed", name)
            heartbeat[name] = time.time()
            STOP.wait(max(5, int(settings()["poll"].get(interval_key, 60))))
    t = threading.Thread(target=run, name=f"worker-{name}", daemon=True)
    t.start()
    return t


def _maintenance():
    while not STOP.is_set():
        store.prune_old_data()
        heartbeat["maintenance"] = time.time()
        if STOP.wait(6 * 3600):
            return


_started = False


def start_workers():
    global _started
    if _started:
        return
    _started = True
    ALERTS.start()
    _loop("pppoe", poll_pppoe, "pppoe", 1)
    _loop("iface", poll_ifaces, "iface", 3)
    _loop("hosts", poll_hosts, "hosts", 2)
    _loop("olt", poll_olts, "olt", 5)
    threading.Thread(target=_maintenance, name="worker-maintenance", daemon=True).start()
    from . import backup
    backup.start_scheduler()
    from . import guard
    guard.start(STOP)
    from . import topsites
    topsites.start(STOP)
    log.info("background workers started")


def run_async(fn):
    threading.Thread(target=fn, daemon=True).start()
