"""Attack and router-health watch.

Every `interval` seconds each router is asked (RouterOS API) for its connection-tracking table and system health.
* Attack: SYN flood, UDP flood, ICMP flood, connection flood from one source, and DDoS (many sources -> one target).
  The alert names the target and the top source IPs.
* Health: CPU, memory, disk, temperature, connection-tracking table filling up, router reboot.
Alerts repeat at most once per `cooldown` seconds per incident and a recovery message is sent when it ends.
"""
import logging
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

from . import mikrotik, store
from .alerts import ALERTS
from .util import is_private_ip, to_float, to_int

log = logging.getLogger("ispmon.guard")

FULL_DUMP_LIMIT = 150_000      # above this the connection table is not downloaded in full (only SYN states)
SYN_STATES = ("syn-sent", "syn-received")
TEMP_SENSORS = ("temperature", "cpu-temperature", "board-temperature1", "board-temperature2", "sfp-temperature")
KIND_TITLE = {"syn": "SYN flood", "udp": "UDP flood", "icmp": "ICMP flood", "conn": "Connection flood",
              "ddos": "DDoS: many sources hitting one target"}


def _ip(addr):
    a = str(addr or "")
    return a.rsplit(":", 1)[0] if a.count(":") == 1 else a


def _src_label(ip, n):
    return f"{ip} ({n} conns, {'customer/LAN' if is_private_ip(ip) else 'internet'})"


def analyze_connections(conns, th, top=5):
    """Pure function: list of connection dicts -> list of findings.
    finding = {key, kind, title, target, total, sources:[(ip, n)], detail}"""
    by_src, syn, udp, icmp = Counter(), Counter(), Counter(), Counter()
    by_dst = defaultdict(Counter)
    dst_kind = defaultdict(Counter)
    for c in conns:
        s, d = _ip(c.get("src-address")), _ip(c.get("dst-address"))
        if not s:
            continue
        proto = str(c.get("protocol", "")).lower()
        by_src[s] += 1
        if d:
            by_dst[d][s] += 1
        st = str(c.get("tcp-state", "")).lower()
        if proto == "tcp" and st in SYN_STATES:
            syn[s] += 1
            dst_kind[d]["syn"] += 1
        elif proto == "udp":
            udp[s] += 1
            dst_kind[d]["udp"] += 1
        elif proto.startswith("icmp"):
            icmp[s] += 1
            dst_kind[d]["icmp"] += 1
    out = []
    for kind, counter, limit in (("syn", syn, th["syn_per_src"]), ("udp", udp, th["udp_per_src"]),
                                 ("icmp", icmp, th["icmp_per_src"]), ("conn", by_src, th["conn_per_src"])):
        bad = [(ip, n) for ip, n in counter.items() if n >= limit]
        for ip, n in sorted(bad, key=lambda x: -x[1])[:top]:
            out.append({"key": f"{kind}:{ip}", "kind": kind, "title": KIND_TITLE[kind], "target": "",
                        "total": n, "sources": [(ip, n)],
                        "detail": f"{n} {'half-open TCP ' if kind == 'syn' else ''}connections from one source (limit {limit})"})
    for dst, srcs in by_dst.items():
        if dst and len(srcs) >= th["victim_sources"]:
            kinds = dst_kind[dst]
            mix = ", ".join(f"{k.upper()} {v}" for k, v in kinds.most_common(3)) or "mixed"
            out.append({"key": f"ddos:{dst}", "kind": "ddos", "title": KIND_TITLE["ddos"], "target": dst,
                        "total": sum(srcs.values()), "sources": srcs.most_common(top),
                        "detail": f"{len(srcs)} different sources, {sum(srcs.values())} connections ({mix})"})
    return out


def analyze_health(res, sensors, tracking, th):
    """-> list of {key, name, value, bad, msg}. Only checks whose data exists are returned."""
    out = []

    def chk(key, name, value, limit, unit, fmt=None):
        if value is None:
            return
        out.append({"key": key, "name": name, "value": value, "bad": value >= limit,
                    "msg": f"{name} {value}{unit} (limit {limit}{unit})"})

    chk("cpu", "CPU load", to_int(res.get("cpu-load"), -1) if res.get("cpu-load") not in (None, "") else None, th["cpu_pct"], "%")
    tot, free = to_int(res.get("total-memory")), to_int(res.get("free-memory"))
    if tot:
        chk("mem", "Memory used", round(100 * (tot - free) / tot), th["mem_pct"], "%")
    ht, hf = to_int(res.get("total-hdd-space")), to_int(res.get("free-hdd-space"))
    if ht:
        chk("disk", "Disk used", round(100 * (ht - hf) / ht), th["disk_pct"], "%")
    for s in sensors or []:
        pairs = [(s.get("name"), s.get("value"))] if "name" in s else list(s.items())
        for name, val in pairs:
            if name in TEMP_SENSORS and str(val).replace(".", "", 1).isdigit():
                chk(f"temp:{name}", f"Temperature ({name})", round(to_float(val)), th["temp_c"], "°C")
    mx, cur = to_int((tracking or {}).get("max-entries")), to_int((tracking or {}).get("total-entries"))
    if mx and cur:
        chk("conntrack", "Connection table", round(100 * cur / mx), th["conntrack_pct"], "%")
    return out


class Watch:
    """Alert state: debounce, cooldown and recovery per router."""

    def __init__(self):
        self.active = {}          # (router, key) -> {"last": ts, "clean": 0, "title": str}
        self.uptime = {}          # router -> last uptime seconds
        self.lock = threading.Lock()

    def update(self, router, findings, th, now=None):
        """findings: [{key, title, level, fields}] currently bad. Emits alerts and recoveries."""
        now = now or time.time()
        seen = set()
        with self.lock:
            for f in findings:
                k = (router, f["key"])
                seen.add(k)
                st = self.active.get(k)
                if st is None or now - st["last"] >= th["cooldown"]:
                    ALERTS.emit(f["cat"], f["title"] if st is None else f["title"] + " (still ongoing)",
                                f["fields"], f.get("level", "critical"))
                    self.active[k] = {"last": now, "clean": 0, "title": f["title"], "cat": f["cat"], "fields": f["fields"]}
                else:
                    st["clean"] = 0
            for k in [k for k in self.active if k[0] == router and k not in seen]:
                st = self.active[k]
                st["clean"] += 1
                if st["clean"] >= 2:
                    fl = {kk: vv for kk, vv in st["fields"].items() if kk in ("Router", "Target", "Type")}
                    ALERTS.emit(st["cat"], st["title"] + " ended", fl, "ok")
                    del self.active[k]

    def reboot(self, router, uptime_s):
        prev = self.uptime.get(router)
        self.uptime[router] = uptime_s
        return prev is not None and uptime_s + 30 < prev


WATCH = Watch()


def parse_uptime(s):
    """RouterOS uptime like '1w2d03:04:05' -> seconds."""
    import re
    m = re.match(r"^(?:(\d+)w)?(?:(\d+)d)?(?:(\d+):(\d+):(\d+))?$", str(s or ""))
    if not m:
        return None
    w, d, h, mi, sec = (int(x or 0) for x in m.groups())
    return ((w * 7 + d) * 24 + h) * 3600 + mi * 60 + sec


def fetch(info):
    with mikrotik.session(info) as api:
        res = (api.get_resource("/system/resource").get() or [{}])[0]
        try:
            sensors = api.get_resource("/system/health").get()
        except Exception:
            sensors = []
        try:
            tracking = (api.get_resource("/ip/firewall/connection/tracking").get() or [{}])[0]
        except Exception:
            tracking = {}
        conns, partial = [], False
        total = to_int(tracking.get("total-entries"))
        try:
            if total and total > FULL_DUMP_LIMIT:
                partial = True
                conns, _ = mikrotik.connections(api, states=SYN_STATES)
            else:
                conns, complete = mikrotik.connections(api)
                partial = not complete
        except Exception as e:
            log.warning("connection table unavailable: %s", e)
    return res, sensors, tracking, conns, partial


def check_router(name, info, th):
    res, sensors, tracking, conns, partial = fetch(info)
    findings = []
    for f in analyze_connections(conns, th):
        fields = {"Router": name, "Type": f["title"], "Details": f["detail"]}
        if f["target"]:
            fields["Target"] = f["target"]
        fields["Top sources"] = "\n" + "\n".join(_src_label(ip, n) for ip, n in f["sources"])
        findings.append({"key": f["key"], "cat": "attack", "title": f["title"] + " detected", "fields": fields, "level": "critical"})
    if partial:
        log.info("%s: connection table has more than %s entries, only SYN states were checked", name, FULL_DUMP_LIMIT)
    for h in analyze_health(res, sensors, tracking, th):
        if h["bad"]:
            findings.append({"key": "health:" + h["key"], "cat": "health", "title": h["name"] + " high",
                             "fields": {"Router": name, "Problem": h["msg"]}, "level": "warning"})
    WATCH.update(name, findings, th)
    up = parse_uptime(res.get("uptime"))
    if up is not None and WATCH.reboot(name, up):
        ALERTS.emit("health", "Router rebooted", {"Router": name, "Uptime": res.get("uptime", "")}, "warning")


def thresholds():
    return store.STATE["settings"]["guard"]


def run_once():
    th = thresholds()
    if not th.get("enabled"):
        return
    routers = dict(store.STATE["routers"])

    def one(item):
        try:
            check_router(item[0], item[1], th)
        except Exception as e:     # unreachable routers are reported by the router poller
            log.debug("guard %s: %s", item[0], e)
    with ThreadPoolExecutor(max_workers=min(4, max(1, len(routers)))) as ex:
        list(ex.map(one, routers.items()))


def start(stop_event):
    def run():
        stop_event.wait(15)
        while not stop_event.is_set():
            try:
                run_once()
            except Exception:
                log.exception("guard loop")
            stop_event.wait(max(15, to_int(thresholds().get("interval"), 30)))
    threading.Thread(target=run, name="worker-guard", daemon=True).start()
