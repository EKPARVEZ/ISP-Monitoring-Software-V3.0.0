"""Persistent configuration (config.json) and history database (SQLite)."""
import copy
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager

from werkzeug.security import generate_password_hash

log = logging.getLogger("ispmon.store")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_FILE = os.environ.get("ISPMON_CONFIG", os.path.join(BASE_DIR, "config.json"))
DB_FILE = os.environ.get("ISPMON_DB", os.path.join(BASE_DIR, "history.db"))

# RLock: load_config() calls save_config() while holding the lock. The old
# non-reentrant Lock deadlocked on first start / corrupt config.
CONFIG_LOCK = threading.RLock()

DEFAULT_TELEGRAM = {
    "token": "", "chat_id": "", "chat_id_network": "", "enabled": False, "proxy": "",
    "notify_pppoe": True, "notify_iface": True, "notify_olt": True,
    "notify_hosts": True, "notify_router": True, "notify_attack": True, "notify_health": True,
}
DEFAULT_ACS = {"url": "", "user": "", "password": ""}

DEFAULT_BACKUP = {
    "enabled": False, "time": "02:00", "days": [0, 1, 2, 3, 4, 5, 6], "kinds": ["rsc", "backup"],
    "routers": [],                 # [] = every router
    "retention_days": 30, "backup_password": "", "sensitive": True, "last_run": "",
    "email": {"enabled": False, "host": "", "port": 587, "security": "starttls", "user": "", "password": "",
              "from": "", "to": ""},
    "telegram": {"enabled": False},
    "gdrive": {"enabled": False, "client_id": "", "client_secret": "", "refresh_token": "", "folder": "MikroTik Backups"},
    "webdav": {"enabled": False, "url": "", "user": "", "password": ""},
}
DEFAULT_SETTINGS = {
    "timezone": "Asia/Dhaka",
    # Branding is editable from Settings -> Branding and shown on every page.
    "brand": {"name": "ISP Monitor Pro", "logo": ""},
    "poll": {"pppoe": 60, "iface": 30, "hosts": 30, "olt": 120},
    "alerts": {"confirm_cycles": 2, "mass_drop": 10},
    "retention": {"history_days": 30, "hosts_days": 14, "events_days": 90},
    "topsites": {"enabled": True, "interval": 120},
    "guard": {"enabled": True, "interval": 30, "syn_per_src": 100, "udp_per_src": 1000, "icmp_per_src": 200,
              "conn_per_src": 3000, "victim_sources": 300, "conntrack_pct": 85, "cpu_pct": 90, "mem_pct": 90,
              "disk_pct": 90, "temp_c": 75, "cooldown": 600},
}
ROLES = ("master", "admin", "operator", "viewer")

# Panel/action permission keys. "master" always has everything.
PANELS = ("dashboard", "pppoe", "interfaces", "health", "olt", "hosts", "customer", "acs", "backup", "events", "settings", "master")
ACTIONS = ("operate", "disconnect", "torch", "edit_onu", "manage_hosts", "manage_routers", "manage_olts", "manage_users", "manage_settings", "manage_backup", "assign_master")
DEFAULT_PERMS = {
    "master": {"panels": list(PANELS), "actions": list(ACTIONS)},
    "admin": {"panels": ["dashboard", "pppoe", "interfaces", "health", "olt", "hosts", "customer", "acs", "backup", "events", "settings"],
              "actions": ["operate", "disconnect", "torch", "edit_onu", "manage_hosts", "manage_routers", "manage_olts", "manage_users", "manage_settings", "manage_backup"]},
    "operator": {"panels": ["dashboard", "pppoe", "interfaces", "health", "olt", "hosts", "customer", "acs", "events"],
                 "actions": ["operate", "disconnect", "torch", "edit_onu", "manage_hosts"]},
    "viewer": {"panels": ["dashboard", "pppoe", "interfaces", "health", "olt", "hosts", "events"], "actions": []},
}

STATE = {
    "routers": {}, "olts": {}, "hosts": [], "users": {},
    "panels": {},       # panel_id -> {name, created, owner}
    "telegram": copy.deepcopy(DEFAULT_TELEGRAM),
    "settings": copy.deepcopy(DEFAULT_SETTINGS),
    "muted_ifaces": [],
    "onus": {},          # "<olt>|<onu key>" -> {"customer","mac","note"}
    "backup": copy.deepcopy(DEFAULT_BACKUP),
    "acs": copy.deepcopy(DEFAULT_ACS),
    "secret_key": "",
}


def _merge(defaults, data):
    out = copy.deepcopy(defaults)
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(out.get(k), dict) and isinstance(v, dict):
                out[k] = _merge(out[k], v)
            elif k in out:
                out[k] = v
    return out


DEFAULT_PANEL_ID = "default"


def _default_panel():
    return {DEFAULT_PANEL_ID: {"name": "Main panel", "created": int(time.time()), "owner": "", **_panel_defaults()}}


def _panel_defaults():
    return {
        "telegram": copy.deepcopy(DEFAULT_TELEGRAM),
        "settings": copy.deepcopy(DEFAULT_SETTINGS),
        "backup": copy.deepcopy(DEFAULT_BACKUP),
        "acs": copy.deepcopy(DEFAULT_ACS),
        "muted_ifaces": [],
    }


def get_panel(panel_id):
    panels = STATE.setdefault("panels", {})
    p = panels.get(panel_id)
    if not isinstance(p, dict):
        # create missing panel container lazily (safe default)
        if panel_id and panel_id != "*":
            p = {"name": panel_id, "created": int(time.time()), "owner": "", **_panel_defaults()}
            panels[panel_id] = p
        else:
            return None
    for k, v in _panel_defaults().items():
        if k not in p:
            p[k] = copy.deepcopy(v)
    return p


_scope = threading.local()


def scope_panel(panel_id):
    """Thread-local panel scope for request handlers and background workers."""
    _scope.panel = panel_id or ""


def scoped_panel():
    return getattr(_scope, "panel", "")


def panel_settings(panel_id):
    p = get_panel(panel_id) or {}
    s = p.get("settings") if isinstance(p.get("settings"), dict) else STATE.get("settings", DEFAULT_SETTINGS)
    return _merge(DEFAULT_SETTINGS, s)


def panel_telegram(panel_id):
    p = get_panel(panel_id) or {}
    t = p.get("telegram") if isinstance(p.get("telegram"), dict) else STATE.get("telegram", DEFAULT_TELEGRAM)
    return _merge(DEFAULT_TELEGRAM, t)


def panel_backup(panel_id):
    p = get_panel(panel_id) or {}
    b = p.get("backup") if isinstance(p.get("backup"), dict) else STATE.get("backup", DEFAULT_BACKUP)
    return _merge(DEFAULT_BACKUP, b)


def panel_acs(panel_id):
    p = get_panel(panel_id) or {}
    a = p.get("acs") if isinstance(p.get("acs"), dict) else STATE.get("acs", DEFAULT_ACS)
    return _merge(DEFAULT_ACS, a)


def muted_ifaces(panel_id):
    """Interfaces muted by this panel only."""
    if not panel_id or panel_id == "*":
        return list(STATE.get("muted_ifaces", []))
    p = get_panel(panel_id) or {}
    m = p.get("muted_ifaces")
    if not isinstance(m, list):
        m = list(STATE.get("muted_ifaces", [])) if panel_id == DEFAULT_PANEL_ID else []
        p["muted_ifaces"] = m
    return [str(x) for x in m]


def all_muted_ifaces():
    """Union of muted interface keys across panels (router names are globally unique)."""
    out = set(STATE.get("muted_ifaces", []))
    for pid in STATE.get("panels", {}):
        out.update(muted_ifaces(pid))
    return sorted(out)


def object_panel(kind, name):
    """Owning panel of a router / OLT / host by name."""
    if kind == "router":
        return str((STATE.get("routers", {}).get(name) or {}).get("panel") or DEFAULT_PANEL_ID)
    if kind == "olt":
        return str((STATE.get("olts", {}).get(name) or {}).get("panel") or DEFAULT_PANEL_ID)
    if kind == "host":
        h = next((x for x in STATE.get("hosts", []) if x.get("id") == name or x.get("name") == name or x.get("ip") == name), None)
        return str((h or {}).get("panel") or DEFAULT_PANEL_ID)
    return DEFAULT_PANEL_ID


def _default_users():
    return {"admin": {"password_hash": generate_password_hash("admin123"), "role": "admin",
                      "created": int(time.time()), "panel": DEFAULT_PANEL_ID,
                      "perms": copy.deepcopy(DEFAULT_PERMS["admin"]), "routers": []}}


_loaded_mtime = 0


def _mtime():
    try:
        return os.stat(CONFIG_FILE).st_mtime_ns
    except OSError:
        return 0


def reload_if_changed():
    """Pick up edits made by another process / a restored file (cheap stat per request)."""
    if _mtime() != _loaded_mtime:
        log.info("config.json changed on disk - reloading")
        load_config()


# ----------------------------------------------------------------------- config
def save_config():
    with CONFIG_LOCK:
        data = {
            "routers": STATE["routers"], "olts": STATE["olts"],
            "hosts": [{k: h.get(k) for k in ("id", "name", "ip", "type", "port", "enabled", "panel", "vias", "via")}
                      for h in STATE["hosts"]],
            "users": STATE["users"], "panels": STATE.get("panels", {}),
            "telegram": STATE["telegram"],
            "settings": STATE["settings"], "muted_ifaces": STATE["muted_ifaces"],
            "onus": STATE["onus"], "backup": STATE["backup"], "acs": STATE["acs"], "secret_key": STATE["secret_key"],
        }
        tmp = CONFIG_FILE + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, CONFIG_FILE)  # atomic; no remove()+rename() gap
            try:
                os.chmod(CONFIG_FILE, 0o600)  # file holds router passwords
            except OSError:
                pass
            global _loaded_mtime
            _loaded_mtime = _mtime()
            return True
        except Exception:
            log.exception("could not save config")
            return False


def load_config():
    with CONFIG_LOCK:
        d = {}
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, encoding="utf-8") as f:
                    d = json.load(f)
                if not isinstance(d, dict):
                    raise ValueError("config root is not an object")
            except Exception as e:
                bak = CONFIG_FILE + f".corrupt-{int(time.time())}"
                log.error("config unreadable (%s) - keeping a copy at %s", e, bak)
                try:
                    os.replace(CONFIG_FILE, bak)
                except OSError:
                    pass
                d = {}
        panels = d.get("panels") if isinstance(d.get("panels"), dict) else {}
        clean_panels = {}
        for pid, p in panels.items():
            if not isinstance(p, dict):
                continue
            pid = str(pid).strip()[:48]
            if not pid:
                continue
            name = str(p.get("name") or pid).strip()[:60] or pid
            base = _panel_defaults()
            cp = {"name": name, "created": int(p.get("created") or time.time()), "owner": str(p.get("owner") or "")[:64]}
            cp["telegram"] = _merge(DEFAULT_TELEGRAM, p.get("telegram") if isinstance(p.get("telegram"), dict) else {})
            cp["settings"] = _merge(DEFAULT_SETTINGS, p.get("settings") if isinstance(p.get("settings"), dict) else {})
            cp["backup"] = _merge(DEFAULT_BACKUP, p.get("backup") if isinstance(p.get("backup"), dict) else {})
            cp["acs"] = _merge(DEFAULT_ACS, p.get("acs") if isinstance(p.get("acs"), dict) else {})
            cp["muted_ifaces"] = [x for x in p.get("muted_ifaces", []) if isinstance(x, str)]
            clean_panels[pid] = cp
        if not clean_panels:
            clean_panels = _default_panel()
            # migrate old global settings into default panel
            dp = next(iter(clean_panels))
            clean_panels[dp].update(_panel_defaults())
        STATE["panels"] = clean_panels
        default_panel = next(iter(STATE["panels"]))

        STATE["routers"] = d.get("routers") if isinstance(d.get("routers"), dict) else {}
        for rn, r in list(STATE["routers"].items()):
            if not isinstance(r, dict):
                STATE["routers"].pop(rn, None)
                continue
            p = str(r.get("panel") or default_panel)
            r["panel"] = p if p in STATE["panels"] else default_panel
        STATE["olts"] = d.get("olts") if isinstance(d.get("olts"), dict) else {}
        for on, o in list(STATE["olts"].items()):
            if not isinstance(o, dict):
                STATE["olts"].pop(on, None)
                continue
            p = str(o.get("panel") or default_panel)
            o["panel"] = p if p in STATE["panels"] else default_panel
        # Global settings are kept as fallback; real per-panel settings live in panels[*].
        STATE["telegram"] = _merge(DEFAULT_TELEGRAM, d.get("telegram"))
        STATE["settings"] = _merge(DEFAULT_SETTINGS, d.get("settings"))
        STATE["muted_ifaces"] = [x for x in d.get("muted_ifaces", []) if isinstance(x, str)]
        STATE["backup"] = _merge(DEFAULT_BACKUP, d.get("backup"))
        STATE["acs"] = _merge(DEFAULT_ACS, d.get("acs"))
        # migrate legacy global config into default panel when panel has no explicit config
        dp = STATE["panels"].get(default_panel) or {}
        for k, val in (("telegram", STATE["telegram"]), ("settings", STATE["settings"]), ("backup", STATE["backup"]), ("acs", STATE["acs"])):
            if not isinstance(dp.get(k), dict) or not dp.get(k):
                dp[k] = copy.deepcopy(val)
        if not dp.get("muted_ifaces"):
            dp["muted_ifaces"] = list(STATE["muted_ifaces"])
        STATE["panels"][default_panel] = dp
        STATE["onus"] = {str(k): {f: str(v.get(f, ""))[:200] for f in ("customer", "mac", "note", "username")}
                         for k, v in (d.get("onus") or {}).items() if isinstance(v, dict)}

        hosts, seen = [], set()
        for h in d.get("hosts", []) if isinstance(d.get("hosts"), list) else []:
            if not isinstance(h, dict) or not h.get("ip"):
                continue
            hid = h.get("id") or uuid.uuid4().hex[:10]
            if hid in seen:
                hid = uuid.uuid4().hex[:10]
            seen.add(hid)
            p = str(h.get("panel") or default_panel)
            host = {"id": hid, "name": h.get("name") or h["ip"], "ip": h["ip"],
                    "type": h.get("type") if h.get("type") in ("icmp", "tcp") else "icmp",
                    "port": h.get("port"), "enabled": h.get("enabled", True) is not False,
                    "panel": p if p in STATE["panels"] else default_panel}
            if "vias" in h or "via" in h:
                host["vias"] = h.get("vias") if isinstance(h.get("vias"), list) else ([h["via"]] if h.get("via") else [""])
            hosts.append(host)
        STATE["hosts"] = hosts

        users = d.get("users") if isinstance(d.get("users"), dict) else {}
        users = {u: v for u, v in users.items() if isinstance(v, dict) and v.get("password_hash")}
        for name, v in users.items():
            if v.get("role") not in ROLES:
                v["role"] = "admin" if v.get("role") == "admin" else "viewer"
            # Master is always global. Admin/Operator/Viewer may be limited to specific routers.
            v["routers"] = [str(x) for x in v.get("routers", []) if isinstance(x, str)] if v.get("role") != "master" else []
            # Panel/workspace isolation: master sees all; every other user belongs to one panel.
            # Existing/legacy users without panel are placed in default panel.
            panel = str(v.get("panel") or "").strip()
            if v.get("role") == "master":
                panel = "*"
            elif not panel or panel not in STATE["panels"]:
                panel = default_panel
            v["panel"] = panel[:48]
            # normalize permissions (master always full; others default by role, then merge saved overrides)
            base = copy.deepcopy(DEFAULT_PERMS.get(v.get("role"), DEFAULT_PERMS["viewer"]))
            saved = v.get("perms") if isinstance(v.get("perms"), dict) else {}
            panels = [x for x in saved.get("panels", base["panels"]) if x in PANELS] if isinstance(saved.get("panels"), list) else list(base["panels"])
            actions = [x for x in saved.get("actions", base["actions"]) if x in ACTIONS] if isinstance(saved.get("actions"), list) else list(base["actions"])
            if v.get("role") == "master":
                panels, actions = list(PANELS), list(ACTIONS)
            if v.get("role") == "admin":
                # Admin panel access is configurable. Master panel is explicit opt-in.
                if not (isinstance(saved.get("panels"), list) and "master" in saved.get("panels")):
                    panels = [p for p in panels if p != "master"]
            if "dashboard" not in panels:
                panels.insert(0, "dashboard")
            v["perms"] = {"panels": panels, "actions": actions}
        if not any(v.get("role") in ("admin", "master") for v in users.values()):
            users.update(_default_users())
            STATE.setdefault("panels", clean_panels)
            if not STATE["panels"]:
                STATE["panels"] = _default_panel()
        STATE["users"] = users

        key = d.get("secret_key")
        STATE["secret_key"] = key if isinstance(key, str) and len(key) >= 32 else secrets.token_hex(32)
        save_config()  # normalises/migrates the file


# --------------------------------------------------------------------- database
@contextmanager
def db():
    conn = sqlite3.connect(DB_FILE, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _columns(conn, table):
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}


def init_db():
    with db() as c:
        try:
            c.execute("PRAGMA journal_mode=WAL")
        except sqlite3.DatabaseError:
            pass
        c.execute("""CREATE TABLE IF NOT EXISTS iface_history
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, router TEXT, iface TEXT,
                      rx INTEGER, tx INTEGER, timestamp INTEGER)""")
        for col, ddl in (("panel", "TEXT DEFAULT ''"),):
            if col not in _columns(c, "iface_history"):
                c.execute(f"ALTER TABLE iface_history ADD COLUMN {col} {ddl}")
        c.execute("CREATE INDEX IF NOT EXISTS idx_ifh ON iface_history(router, iface, timestamp)")
        c.execute("""CREATE TABLE IF NOT EXISTS alert_log
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, category TEXT,
                      message TEXT, delivered INTEGER, error TEXT)""")
        cols = _columns(c, "alert_log")
        for col, ddl in (("level", "TEXT DEFAULT 'info'"), ("title", "TEXT DEFAULT ''"), ("panel", "TEXT DEFAULT ''")):
            if col not in cols:
                c.execute(f"ALTER TABLE alert_log ADD COLUMN {col} {ddl}")
        c.execute("CREATE INDEX IF NOT EXISTS idx_alert_ts ON alert_log(ts)")
        c.execute("""CREATE TABLE IF NOT EXISTS pppoe_stats
                     (ts INTEGER, router TEXT, online INTEGER, offline INTEGER)""")
        if "panel" not in _columns(c, "pppoe_stats"):
            c.execute("ALTER TABLE pppoe_stats ADD COLUMN panel TEXT DEFAULT ''")
        c.execute("CREATE INDEX IF NOT EXISTS idx_pppoe_ts ON pppoe_stats(ts)")
        c.execute("""CREATE TABLE IF NOT EXISTS host_history
                     (ts INTEGER, host_id TEXT, latency REAL)""")
        for col, ddl in (("src", "TEXT DEFAULT ''"), ("panel", "TEXT DEFAULT ''")):
            if col not in _columns(c, "host_history"):
                c.execute(f"ALTER TABLE host_history ADD COLUMN {col} {ddl}")
        c.execute("CREATE INDEX IF NOT EXISTS idx_host ON host_history(host_id, ts)")
        c.execute("""CREATE TABLE IF NOT EXISTS audit_log
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, user TEXT,
                      ip TEXT, action TEXT, detail TEXT)""")
        for col, ddl in (("panel", "TEXT DEFAULT ''"),):
            if col not in _columns(c, "audit_log"):
                c.execute(f"ALTER TABLE audit_log ADD COLUMN {col} {ddl}")
        c.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts)")
        c.execute("""CREATE TABLE IF NOT EXISTS dest_prefix
                     (hour INTEGER, router TEXT, prefix TEXT, hits INTEGER, PRIMARY KEY(hour, router, prefix))""")
        c.execute("""CREATE TABLE IF NOT EXISTS prefix_asn (prefix TEXT PRIMARY KEY, asn INTEGER, org TEXT, ts INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS backup_log
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, router TEXT, kind TEXT, status TEXT,
                      size INTEGER, name TEXT, detail TEXT, trigger TEXT)""")
        if "panel" not in _columns(c, "backup_log"):
            c.execute("ALTER TABLE backup_log ADD COLUMN panel TEXT DEFAULT ''")
        c.execute("CREATE INDEX IF NOT EXISTS idx_backup_ts ON backup_log(ts)")


def audit(user, ip, action, detail="", panel=""):
    try:
        with db() as c:
            c.execute("INSERT INTO audit_log(ts,user,ip,action,detail,panel) VALUES (?,?,?,?,?,?)",
                      (int(time.time()), str(user)[:64], str(ip)[:64], str(action)[:64], str(detail)[:500], str(panel or "")[:48]))
            c.execute("DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT 2000)")
    except Exception:
        log.exception("audit write failed")


def prune_old_data():
    # Keep whichever panel asks for the longest retention so no panel loses history early.
    rs = [panel_settings(pid)["retention"] for pid in STATE.get("panels", {})] or [STATE["settings"]["retention"]]
    now = int(time.time())
    try:
        with db() as c:
            c.execute("DELETE FROM iface_history WHERE timestamp < ?",
                      (now - max(int(x["history_days"]) for x in rs) * 86400,))
            c.execute("DELETE FROM pppoe_stats WHERE ts < ?",
                      (now - max(int(x["history_days"]) for x in rs) * 86400,))
            c.execute("DELETE FROM host_history WHERE ts < ?",
                      (now - max(int(x["hosts_days"]) for x in rs) * 86400,))
            c.execute("DELETE FROM alert_log WHERE ts < ?",
                      (now - max(int(x["events_days"]) for x in rs) * 86400,))
            c.execute("DELETE FROM audit_log WHERE ts < ?", (now - 365 * 86400,))
    except Exception:
        log.exception("prune failed")
