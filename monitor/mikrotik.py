"""RouterOS API access (PPPoE, interfaces, health, torch)."""
import re
from contextlib import contextmanager

import routeros_api

from .util import to_bool, to_int, to_float

API_TIMEOUT = 12.0


@contextmanager
def session(info, timeout=API_TIMEOUT):
    pool = routeros_api.RouterOsApiPool(
        info["ip"], username=info["user"], password=info.get("pass", ""),
        port=to_int(info.get("port"), 8728), plaintext_login=True,
        use_ssl=to_bool(info.get("ssl")), ssl_verify=False, ssl_verify_hostname=False)
    pool.socket_timeout = timeout
    try:
        yield pool.get_api()
    finally:
        try:
            pool.disconnect()
        except Exception:
            pass


def _s(v, default=""):
    if isinstance(v, bytes):
        v = v.decode("utf-8", "ignore")
    return default if v is None else str(v)


# ------------------------------------------------------------- router + PPPoE
def fetch_router(info):
    """One connection per cycle: system status + PPPoE secrets + active sessions."""
    rows, perr = None, ""
    with session(info, timeout=90) as api:      # big secret tables over WAN links can be slow
        res = (api.get_resource("/system/resource").get() or [{}])[0]
        try:
            identity = (api.get_resource("/system/identity").get() or [{}])[0].get("name", "")
        except Exception:
            identity = ""
        try:
            secrets = api.get_resource("/ppp/secret").get()
            actives = api.get_resource("/ppp/active").get()
            rows = build_pppoe_rows(secrets, actives)
        except Exception as e:                  # router IS reachable; only the PPPoE read failed
            perr = (str(e) or e.__class__.__name__)[:200]
    total_mem = to_int(res.get("total-memory"))
    free_mem = to_int(res.get("free-memory"))
    status = {
        "identity": identity, "version": res.get("version", ""), "uptime": res.get("uptime", ""),
        "board": res.get("board-name", ""), "cpu_load": to_int(res.get("cpu-load")),
        "mem_used_pct": round(100 * (total_mem - free_mem) / total_mem, 1) if total_mem else None,
    }
    return status, rows, perr


def build_pppoe_rows(secrets, actives):
    active_map = {a.get("name"): a for a in actives if a.get("name")}
    rows, seen = [], set()
    for sec in secrets:
        name = sec.get("name", "")
        if not name:
            continue
        seen.add(name)
        disabled = to_bool(sec.get("disabled"))
        a = active_map.get(name)
        row = {"username": name, "service": sec.get("service", "any"), "profile": sec.get("profile", ""),
               "comment": sec.get("comment", ""), "disabled": disabled}
        if a:
            row.update(status="ONLINE", caller_id=a.get("caller-id", "—"), address=a.get("address", "—"),
                       uptime=a.get("uptime", ""), interface=_s(a.get("interface")) or f"<pppoe-{name}>")
        else:
            row.update(status="DISABLED" if disabled else "OFFLINE", caller_id="—",
                       address=sec.get("remote-address", "—"), uptime="")
        rows.append(row)
    for name, a in active_map.items():  # RADIUS / profile-only users have no local secret
        if name not in seen:
            rows.append({"username": name, "service": a.get("service", "pppoe"), "profile": "", "comment": "RADIUS",
                         "disabled": False, "status": "ONLINE", "caller_id": a.get("caller-id", "—"),
                         "address": a.get("address", "—"), "uptime": a.get("uptime", "")})
    return rows


def disconnect_user(info, username):
    with session(info) as api:
        res = api.get_resource("/ppp/active")
        items = res.get(name=username)
        for it in items:
            res.remove(id=it.get("id") or it.get(".id"))
        return len(items)


# ------------------------------------------------------------------ interfaces
_SPEED_RE = re.compile(r"([\d.]+)\s*([gm])", re.I)


def parse_speed(raw):
    m = _SPEED_RE.search(str(raw or ""))
    if not m:
        return None
    v = float(m.group(1))
    return int(v * 1000) if m.group(2).lower() == "g" else int(v)


def guess_speed(name):
    n = name.lower()
    if any(k in n for k in ("sfp-sfpplus", "sfpplus", "sfp+", "10g")):
        return 10000
    if "sfp" in n or "combo" in n:
        return 1000
    return None


WANTED_TYPES = ("ether", "sfp", "vlan", "gpon", "xpon", "bridge", "bond", "wlan", "wifi")


def fetch_interfaces_raw(info):
    with session(info) as api:
        ifaces = api.get_resource("/interface").get()
        speeds = {}
        try:
            for e in api.get_resource("/interface/ethernet").get():
                sp = parse_speed(e.get("speed") or e.get("rate"))
                if sp:
                    speeds[e.get("name")] = sp
        except Exception:
            pass
    rows = []
    for i in ifaces:
        name, itype = i.get("name", ""), str(i.get("type", "")).lower()
        if not any(t in itype for t in WANTED_TYPES):
            continue
        if itype.startswith("pppoe") or itype.startswith("l2tp") or itype.startswith("pptp"):
            continue
        rows.append({
            "name": name, "type": i.get("type", ""), "comment": i.get("comment", ""),
            "running": to_bool(i.get("running")), "disabled": to_bool(i.get("disabled")),
            "mtu": i.get("actual-mtu", i.get("mtu", "—")),
            "rx": to_int(i.get("rx-byte") or i.get("rx-bytes")), "tx": to_int(i.get("tx-byte") or i.get("tx-bytes")),
            "parent": i.get("interface", ""),
            "speed": speeds.get(name) or guess_speed(name),
        })
    by_name = {r["name"]: r for r in rows}
    for r in rows:  # VLANs inherit the physical port speed
        if not r["speed"] and r["parent"] in by_name:
            r["speed"] = by_name[r["parent"]]["speed"]
    return rows


# ---------------------------------------------------------------------- health
def fetch_health(info):
    with session(info) as api:
        res = (api.get_resource("/system/resource").get() or [{}])[0]
        try:
            cores = api.get_resource("/system/resource/cpu").get()
        except Exception:
            cores = []
        try:
            sensors = api.get_resource("/system/health").get()
        except Exception:
            sensors = []
        try:
            identity = (api.get_resource("/system/identity").get() or [{}])[0].get("name", "")
        except Exception:
            identity = ""
        sfps = []
        ether = api.get_resource("/interface/ethernet")
        for iface in api.get_resource("/interface").get():
            name, itype = iface.get("name", ""), str(iface.get("type", "")).lower()
            if "ether" not in itype and "sfp" not in itype:
                continue
            try:
                mon = ether.call("monitor", {"numbers": name, "once": ""})
            except Exception:
                continue
            if not mon:
                continue
            m = mon[0]
            if not any(k.startswith("sfp-") for k in m):
                continue  # plain copper port - nothing optical to show
            sfps.append({
                "interface": name, "model": m.get("sfp-vendor-part-number") or m.get("sfp-type", "SFP"),
                "vendor": m.get("sfp-vendor-name", ""), "temp": m.get("sfp-temperature", "—"),
                "voltage": m.get("sfp-supply-voltage", "—"), "tx": m.get("sfp-tx-power", "—"),
                "rx": m.get("sfp-rx-power", "—"), "status": m.get("status", "unknown"),
                "rate": m.get("rate", "")})
    total, free = to_int(res.get("total-memory")), to_int(res.get("free-memory"))
    htotal, hfree = to_int(res.get("total-hdd-space")), to_int(res.get("free-hdd-space"))
    return {
        "identity": identity, "board": res.get("board-name", ""), "version": res.get("version", ""),
        "cpu_model": res.get("cpu", "N/A"), "cpu_freq": res.get("cpu-frequency", "N/A"),
        "cpu_load": to_int(res.get("cpu-load")), "cpu_count": to_int(res.get("cpu-count"), 1),
        "uptime": res.get("uptime", "N/A"), "free_memory": free, "total_memory": total,
        "mem_used_pct": round(100 * (total - free) / total, 1) if total else None,
        "hdd_used_pct": round(100 * (htotal - hfree) / htotal, 1) if htotal else None,
        "cores": [{"load": to_int(c.get("load")), "irq": c.get("irq", "0%")} for c in cores],
        "health": [{"name": h.get("name", "Sensor"), "value": h.get("value", "N/A"), "type": h.get("type", "")}
                   for h in sensors] if sensors and "name" in sensors[0] else
                  [{"name": k, "value": v, "type": ""} for k, v in (sensors[0].items() if sensors else [])
                   if k not in ("id", ".id", "type")],
        "sfp": sfps,
    }


# ----------------------------------------------------------------------- torch
def is_empty_reply(e):
    """RouterOS 7 answers '!empty' when a command has no rows; the API library reports that as 'Malformed sentence'."""
    return "!empty" in str(e)


_RATE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z/]*)\s*$")
_RATE_UNITS = {
    "": 1.0, "bps": 1.0, "b/s": 1.0, "bit/s": 1.0,
    "kbps": 1e3, "kbit/s": 1e3, "mbps": 1e6, "mbit/s": 1e6, "gbps": 1e9, "gbit/s": 1e9,
    "kb/s": 8e3, "kib/s": 8e3, "mb/s": 8e6, "mib/s": 8e6, "gb/s": 8e9, "gib/s": 8e9,
}


def parse_rate(v):
    """RouterOS rates like '1.24Mbps', '340kbps', '0bps', '12.5 Mbit/s' -> bits/second (float)."""
    if v is None:
        return 0.0
    if isinstance(v, (int, float)):
        return float(v)
    s = _s(v).strip()
    try:
        return float(s)
    except ValueError:
        pass
    m = _RATE_RE.match(s)
    if not m:
        return 0.0
    return float(m.group(1)) * _RATE_UNITS.get(m.group(2).lower().strip(), 1.0)


def to_bytes(v):
    """RouterOS byte counters, including human-readable '1.2MiB' style values."""
    if v is None:
        return 0
    if isinstance(v, (int, float)):
        return int(v)
    s = _s(v).strip()
    try:
        return int(s)
    except ValueError:
        pass
    m = _RATE_RE.match(s)
    if not m:
        return 0
    unit = m.group(2).lower().strip()
    mult = {"": 1, "b": 1, "k": 1024, "kb": 1000, "kib": 1024, "m": 1024 ** 2,
            "mb": 1e6, "mib": 1024 ** 2, "g": 1024 ** 3, "gb": 1e9, "gib": 1024 ** 3}.get(unit, 1)
    return int(float(m.group(1)) * mult)


def _split_addr(a):
    a = _s(a)
    if a.count(":") == 1:
        ip, port = a.rsplit(":", 1)
        return ip, port
    return a, ""


def _torch_rows(api, params):
    """RouterOS 6/7 exposes torch as '/tool/torch' or '/tool/torch/print' depending on version."""
    errors, first_real_error = [], None
    variants = (
        lambda: api.get_resource("/tool").call("torch", params),
        lambda: api.get_resource("/tool/torch").call("print", params),
    )
    for call in variants:
        try:
            rows = call()
            if rows:
                return rows, ""
            errors.append("no traffic in sample")
        except Exception as e:      # noqa: BLE001
            if is_empty_reply(e):
                errors.append("no traffic in sample")
            else:
                errors.append(str(e)[:180])
                if first_real_error is None:
                    first_real_error = e
    if first_real_error is not None:
        raise first_real_error
    return [], " | ".join(errors)


def torch(info, iface, duration=3):
    """Per-flow torch. Values returned by RouterOS are text rates like '1.2Mbps'."""
    params = {"interface": iface, "duration": str(duration)}
    with session(info) as api:
        rows, _err = _torch_rows(api, params)
    flows = []
    for r in rows:
        src, sport = _split_addr(r.get("src-address"))
        dst, dport = _split_addr(r.get("dst-address"))
        flows.append({"src": src, "dst": dst, "sport": _s(r.get("src-port")) or sport,
                      "dport": _s(r.get("dst-port")) or dport,
                      "proto": _s(r.get("ip-protocol") or r.get("protocol") or "ip"),
                      "bps": parse_rate(r.get("tx")) + parse_rate(r.get("rx"))})
    return flows


def torch_with_own(info, iface, duration=3):
    """Torch on an interface plus the router's own IPv4 addresses (to tell our side of a NATed flow from the remote)."""
    flows = torch(info, iface, duration)
    own = set()
    try:
        with session(info) as api:
            for a in api.get_resource("/ip/address").get():
                own.add(_s(a.get("address")).split("/")[0])
    except Exception:
        pass
    return flows, own


def iface_traffic(info, iface):
    """Interface byte/rate counters: rx = traffic from customer, tx = traffic to customer."""
    with session(info) as api:
        try:
            rows = api.get_resource("/interface").call(
                "print", {".proplist": "name,rx-byte,tx-byte,rx-bits-per-second,tx-bits-per-second"},
                {"name": iface})
        except Exception:      # noqa: BLE001 - older RouterOS without bit-rate columns
            rows = api.get_resource("/interface").call("print", {".proplist": "name,rx-byte,tx-byte"}, {"name": iface})
    r = next((x for x in rows if _s(x.get("name")) == iface), None) or (rows[0] if rows else {})
    return {"rx_b": to_bytes(r.get("rx-byte")), "tx_b": to_bytes(r.get("tx-byte")),
            "rx_bps": parse_rate(r.get("rx-bits-per-second")), "tx_bps": parse_rate(r.get("tx-bits-per-second"))}


def conntrack_flows(info, user_ip):
    """Fallback when torch is empty/refused: current connections of the user (either direction)."""
    prefix = user_ip + ":"
    with session(info) as api:
        conns = api.get_resource("/ip/firewall/connection").get()
    flows = []
    for c in conns:
        src_raw, dst_raw = _s(c.get("src-address")), _s(c.get("dst-address"))
        src, sport = _split_addr(src_raw)
        dst, dport = _split_addr(dst_raw)
        from_user = (src == user_ip or src_raw.startswith(prefix))
        to_user = (dst == user_ip or dst_raw.startswith(prefix))
        if not from_user and not to_user:
            continue
        orig_b, repl_b = to_bytes(c.get("orig-bytes")), to_bytes(c.get("repl-bytes"))
        orig_r, repl_r = parse_rate(c.get("orig-rate")), parse_rate(c.get("repl-rate"))
        # peer_is_dst tells engine.py whether 'orig' is upload (from customer) or download (to customer)
        flows.append({"src": src, "dst": dst, "sport": sport, "dport": dport,
                      "proto": _s(c.get("protocol", "tcp")), "peer_is_dst": from_user,
                      "bytes": orig_b + repl_b,
                      "up_bytes": orig_b if from_user else repl_b,
                      "down_bytes": repl_b if from_user else orig_b,
                      "up_bps": orig_r if from_user else repl_r,
                      "down_bps": repl_r if from_user else orig_r})
    return flows


CONN_FIELDS = "src-address,dst-address,protocol,tcp-state"


def connections(api, retries=3, states=None):
    """Read the connection-tracking table. On a busy router RouterOS can answer 'no such item' because entries
    expire while the table is being printed, so the read is retried, then done per protocol, and what could be
    read is returned. -> (rows, complete)"""
    import time as _t
    res = api.get_resource("/ip/firewall/connection")

    def printed(query=None):
        try:
            return res.call("print", {".proplist": CONN_FIELDS}, query or {})
        except Exception as e:      # noqa: BLE001
            if is_empty_reply(e):
                return []
            raise

    last = None
    for i in range(max(1, retries)):
        try:
            return (printed() if not states else [r for st in states for r in printed({"tcp-state": st})]), True
        except Exception as e:      # noqa: BLE001
            last = e
            _t.sleep(0.4 * (i + 1))
    rows, ok = [], 0
    for proto in ("tcp", "udp", "icmp"):
        try:
            rows += printed({"protocol": proto})
            ok += 1
        except Exception as e:      # noqa: BLE001
            last = e
    if not ok:
        raise last
    return rows, ok == 3


# ------------------------------------------------------------------ ping from the router
_TIME_RE = re.compile(r"(?:(\d+)s)?(?:(\d+)ms)?(?:(\d+)us)?$")


def parse_rtt(v):
    """RouterOS ping time ('12ms', '1ms518us', '2s5ms') -> milliseconds, or None."""
    m = _TIME_RE.match(_s(v).strip())
    if not m or not any(m.groups()):
        return None
    sec, ms, us = (int(x or 0) for x in m.groups())
    return round(sec * 1000 + ms + us / 1000, 1)


def ping_from_router(info, targets, count=3):
    """Ping every target FROM the router (one API session). -> {target: ms or None}. Raises if the router
    itself cannot be reached, so the caller never mistakes a dead router for dead hosts."""
    out = {}
    with session(info, timeout=max(15, 3 * count + 5)) as api:
        tool = api.get_resource("/")
        for ip in targets:
            try:
                rows = tool.call("ping", {"address": ip, "count": str(count), "interval": "0.3"})
            except Exception as e:      # noqa: BLE001
                if is_empty_reply(e):
                    out[ip] = None
                    continue
                raise
            times = [t for t in (parse_rtt(r.get("time")) for r in rows) if t is not None]
            out[ip] = round(sum(times) / len(times), 1) if times else None
    return out
