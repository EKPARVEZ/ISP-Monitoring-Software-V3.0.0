"""Top destinations: which networks/sites the customers connect to.

Every `interval` seconds the connection-tracking table of each router is read. A connection is counted once, the
first time it is seen ("visit"). The destination /24 is mapped to its owner (ASN) through ip-api.com and the
owners are grouped, so Google, YouTube and Google CDN appear as one "Google / YouTube" slice."""
import json
import logging
import threading
import time
import urllib.request

from . import mikrotik, store
from .util import is_private_ip, to_int

log = logging.getLogger("ispmon.topsites")

MAX_ENTRIES = 250_000
BATCH = 100
BATCHES_PER_CYCLE = 3
KEEP_DAYS = 8

# ASNs shown under one familiar name
FRIENDLY = {
    "Google / YouTube": {15169, 36040, 43515, 19527, 36561, 41264},
    "Meta (Facebook, WhatsApp, Instagram)": {32934, 63293},
    "Akamai": {20940, 16625, 12222, 34164, 35994, 21342, 18680},
    "Cloudflare": {13335, 209242},
    "Amazon (AWS, CloudFront)": {16509, 14618, 8987},
    "Microsoft": {8075, 8068, 8069},
    "Netflix": {2906, 40027},
    "TikTok (ByteDance)": {138699, 396986, 137775},
    "Apple": {714, 6185},
    "Telegram": {62041, 62014, 59930, 44907, 211157, 62005},
    "Fastly": {54113},
}
ASN_NAME = {a: n for n, s in FRIENDLY.items() for a in s}
_state = {}          # router -> set of connection keys seen in the previous sample
_lock = threading.Lock()
STATUS = {"last": 0, "error": ""}


def prefix_of(ip):
    """IPv4 -> its /24 ('a.b.c.0/24'); anything else -> None."""
    p = str(ip).split(".")
    if len(p) != 4 or not all(x.isdigit() and int(x) < 256 for x in p):
        return None
    return f"{p[0]}.{p[1]}.{p[2]}.0/24"


def _split(addr):
    a = str(addr or "")
    return (a.rsplit(":", 1) + [""])[:2] if a.count(":") == 1 else (a, "")


def count_new(router, conns):
    """-> {prefix: new_connections}. The first sample of a router is only a baseline (nothing is counted)."""
    keys, hits = set(), {}
    for c in conns:
        src, sp = _split(c.get("src-address"))
        dst, dp = _split(c.get("dst-address"))
        if not dst or is_private_ip(dst):
            continue
        pre = prefix_of(dst)
        if not pre:
            continue
        key = hash((src, sp, dst, dp, c.get("protocol", "")))
        keys.add(key)
        prev = _state.get(router)
        if prev is not None and key not in prev:
            hits[pre] = hits.get(pre, 0) + 1
    _state[router] = keys
    return hits


def parse_as(text):
    """ip-api 'as' value 'AS15169 Google LLC' -> (15169, 'Google LLC')"""
    t = str(text or "").strip()
    if t.upper().startswith("AS"):
        head, _, org = t[2:].partition(" ")
        if head.isdigit():
            return int(head), org.strip() or f"AS{head}"
    return 0, t or "Unknown"


def group_name(asn, org):
    return ASN_NAME.get(asn) or (org or "Unknown")


def save_hits(router, hits, now=None):
    if not hits:
        return
    hour = int((now or time.time()) // 3600)
    with store.db() as c:
        c.executemany("""INSERT INTO dest_prefix(hour, router, prefix, hits) VALUES (?,?,?,?)
                         ON CONFLICT(hour, router, prefix) DO UPDATE SET hits = hits + excluded.hits""",
                      [(hour, router, p, n) for p, n in hits.items()])


def _lookup(prefixes):
    """Ask ip-api.com for the owner of each /24 (first address + 1). -> {prefix: (asn, org)}"""
    ips = [p.rsplit(".", 1)[0] + ".1" for p in prefixes]
    payload = json.dumps([{"query": ip, "fields": "query,as,status"} for ip in ips]).encode()
    req = urllib.request.Request("http://ip-api.com/batch", data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=8) as r:
        data = json.loads(r.read())
    out = {}
    for pre, item in zip(prefixes, data):
        out[pre] = parse_as(item.get("as")) if item.get("status") == "success" else (0, "Unknown")
    return out


def resolve_pending(lookup=_lookup):
    """Resolve prefixes that have hits but no owner yet (a few batches per cycle: the free API allows 15 per minute)."""
    with store.db() as c:
        rows = c.execute("""SELECT d.prefix FROM dest_prefix d LEFT JOIN prefix_asn a ON a.prefix = d.prefix
                            WHERE a.prefix IS NULL GROUP BY d.prefix ORDER BY SUM(d.hits) DESC LIMIT ?""",
                         (BATCH * BATCHES_PER_CYCLE,)).fetchall()
    todo = [r[0] for r in rows]
    for i in range(0, len(todo), BATCH):
        chunk = todo[i:i + BATCH]
        try:
            res = lookup(chunk)
        except Exception as e:
            STATUS["error"] = f"Owner lookup failed ({e.__class__.__name__}): the server needs internet access to ip-api.com"
            return
        STATUS["error"] = ""
        with store.db() as c:
            c.executemany("INSERT OR REPLACE INTO prefix_asn(prefix, asn, org, ts) VALUES (?,?,?,?)",
                          [(p, a, o, int(time.time())) for p, (a, o) in res.items()])


def top(hours=24, allowed=None, n=5, panel=None):
    """-> {"total", "rows":[{"name","hits","pct"}], "unresolved"} (top n owners + 'Others')."""
    panel = panel or "*"
    pool = {name for name, info in store.STATE["routers"].items()
            if panel == "*" or (info.get("panel") or store.DEFAULT_PANEL_ID) == panel}
    if allowed is not None:
        pool &= set(allowed)
    since = int(time.time() // 3600) - max(1, hours) + 1
    sql = """SELECT d.router, d.hits, a.asn, a.org FROM dest_prefix d LEFT JOIN prefix_asn a ON a.prefix = d.prefix
             WHERE d.hour >= ?"""
    with store.db() as c:
        rows = c.execute(sql, (since,)).fetchall()
    groups, total, unresolved = {}, 0, 0
    for r in rows:
        router, hits, asn, org = r[0], r[1], r[2], r[3]
        if router not in pool:
            continue
        total += hits
        if org is None:
            unresolved += hits
            continue
        name = group_name(asn or 0, org)
        groups[name] = groups.get(name, 0) + hits
    ordered = sorted(groups.items(), key=lambda kv: -kv[1])
    known = [(k, v) for k, v in ordered if k != "Unknown"]
    out = [{"name": k, "hits": v} for k, v in known[:n]]
    rest = total - sum(x["hits"] for x in out)
    if rest > 0:
        out.append({"name": "Others", "hits": rest})
    for x in out:
        x["pct"] = round(100 * x["hits"] / total, 1) if total else 0
    return {"total": total, "rows": out, "unresolved": round(100 * unresolved / total, 1) if total else 0,
            "error": STATUS["error"], "updated": STATUS["last"]}


def prune():
    cutoff = int(time.time() // 3600) - KEEP_DAYS * 24
    with store.db() as c:
        c.execute("DELETE FROM dest_prefix WHERE hour < ?", (cutoff,))
        c.execute("DELETE FROM prefix_asn WHERE ts < ?", (int(time.time()) - 60 * 86400,))


def sample_router(name, info):
    with mikrotik.session(info) as api:
        try:
            tr = (api.get_resource("/ip/firewall/connection/tracking").get() or [{}])[0]
        except Exception:
            tr = {}
        if to_int(tr.get("total-entries")) > MAX_ENTRIES:
            log.info("%s: more than %s connections, skipped for top destinations", name, MAX_ENTRIES)
            return
        conns, _ = mikrotik.connections(api)
    save_hits(name, count_new(name, conns))


def run_once():
    panels = [pid for pid in store.STATE.get("panels", {}) or {store.DEFAULT_PANEL_ID: {}}]
    enabled = [pid for pid in panels if store.panel_settings(pid)["topsites"].get("enabled")]
    if not enabled:
        return
    for name, info in list(store.STATE["routers"].items()):
        if (info.get("panel") or store.DEFAULT_PANEL_ID) not in enabled:
            continue
        try:
            sample_router(name, info)
        except Exception as e:
            log.debug("topsites %s: %s", name, e)
    STATUS["last"] = int(time.time())
    resolve_pending()


def start(stop):
    def run():
        stop.wait(30)
        n = 0
        while not stop.is_set():
            try:
                run_once()
                n += 1
                if n % 60 == 0:
                    prune()
            except Exception:
                log.exception("topsites loop")
            intervals = [to_int(store.panel_settings(pid)["topsites"].get("interval"), 120) for pid in store.STATE.get("panels", {})]
            stop.wait(max(60, min(intervals) if intervals else 120))
    threading.Thread(target=run, name="worker-topsites", daemon=True).start()
