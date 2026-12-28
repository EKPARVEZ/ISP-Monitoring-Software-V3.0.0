"""ISP Monitor Pro - web application (Flask).

Run:   python app.py            (uses waitress if installed, Flask dev server otherwise)
Env:   ISPMON_HOST, ISPMON_PORT, ISPMON_TRUST_PROXY=1, ISPMON_COOKIE_SECURE=1,
       ISPMON_CONFIG, ISPMON_DB, ISPMON_NO_WORKERS=1 (tests)
"""
import base64
import copy
import csv
import io
import json
import logging
import os
import platform
import re
import secrets
import sys
import threading
import time
import uuid
from datetime import timedelta
from functools import wraps
from logging.handlers import RotatingFileHandler
from urllib.parse import urlparse

from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template, request, send_file, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from monitor import __version__, acs as acs_mod, backup as backup_mod, engine, topsites as topsites_mod, mikrotik, mibscan, oidbook, olt as olt_mod, store
from monitor.alerts import ALERTS, valid_proxy
from monitor.util import to_bool, to_int, valid_host, valid_port

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATE = store.STATE
ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3, "master": 4}
WEAK_PASSWORDS = {"admin123", "admin", "password", "12345678", "123456", "123456789"}
NAME_RE = re.compile(r"^[\w .@()\-]{1,48}$", re.UNICODE)
USER_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")
BRAND_NAME_RE = re.compile(r"^[\w .&()'\-]{2,60}$", re.UNICODE)
DEFAULT_BRAND_NAME = "ISP Monitor Pro"
LOGO_DATA_RE = re.compile(r"^data:(image/(?:png|jpeg|gif|webp));base64,([A-Za-z0-9+/=]+)$")
LOGO_MAGIC = {"image/png": b"\x89PNG\r\n\x1a\n", "image/jpeg": b"\xff\xd8\xff",
              "image/gif": b"GIF8", "image/webp": b"RIFF"}
MAX_LOGO_BYTES = 500 * 1024

# endpoint -> panel key (for panel-level access control)
ENDPOINT_PANEL = {
    "dashboard": "dashboard", "api_summary": "dashboard", "api_topsites": "dashboard",
    "page_pppoe": "pppoe", "api_pppoe": "pppoe", "api_pppoe_history": "pppoe", "api_pppoe_export": "pppoe",
    "api_pppoe_refresh": "pppoe", "api_pppoe_disconnect": "pppoe",
    "page_interfaces": "interfaces", "api_ifaces": "interfaces", "api_graph": "interfaces",
    "api_ifaces_refresh": "interfaces", "api_iface_mute": "interfaces",
    "page_health": "health", "api_health": "health",
    "page_olt": "olt", "api_olt": "olt", "api_olt_onus": "olt", "api_olt_onus_csv": "olt", "api_olt_oidbook": "olt",
    "api_onu_save": "olt", "api_onus_import": "olt", "api_onus_suggest": "olt", "api_onus_link": "olt",
    "api_onus_template": "olt", "api_olt_refresh": "olt",
    "page_hosts": "hosts", "api_hosts": "hosts", "api_host_history": "hosts",
    "api_hosts_add": "hosts", "api_hosts_edit": "hosts", "api_hosts_remove": "hosts", "api_hosts_ping": "hosts",
    "page_customer": "customer", "api_customer": "customer", "api_torch_iface": "customer",
    "page_acs": "acs", "api_acs_devices": "acs", "api_acs_device": "acs",
    "api_acs_apply": "acs", "api_acs_reboot": "acs", "api_acs_factory_reset": "acs",
    "page_backup": "backup", "api_backup": "backup", "api_backup_job": "backup", "api_backup_file": "backup",
    "api_backup_run": "backup", "api_backup_delete": "backup",
    "page_events": "events", "api_events": "events", "api_system": "events",
    "page_settings": "settings", "page_master": "master", "api_master_summary": "master", "api_routers": "settings", "api_router_test": "settings", "api_olts": "settings",
    "api_telegram": "settings", "api_telegram_test": "settings", "api_telegram_detect": "settings",
    "api_settings": "settings", "api_branding": "settings", "api_users": "settings", "api_user_edit": "settings", "api_audit": "settings",
    "api_config_export": "settings", "api_config_import": "settings", "api_acs_settings": "settings",
    "api_backup_settings": "settings", "api_backup_test_dest": "settings", "api_backup_test_ssh": "settings",
    "api_olt_autodetect": "olt", "api_olt_autodetect_status": "olt", "api_olt_mibscan": "olt", "api_olt_oids": "olt",
    "api_olt_explore": "olt",
    "api_panels": "master", "api_panel_delete": "master", "api_panel_select": "master",
    "page_account": "account",
}


# ----------------------------------------------------------------------- logging
def setup_logging():
    os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    root = logging.getLogger("ispmon")
    if root.handlers:
        return
    root.setLevel(logging.INFO)
    fh = RotatingFileHandler(os.path.join(BASE_DIR, "logs", "ispmon.log"), maxBytes=2_000_000, backupCount=5,
                             encoding="utf-8")
    sh = logging.StreamHandler()
    for h in (fh, sh):
        h.setFormatter(fmt)
        root.addHandler(h)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


setup_logging()
log = logging.getLogger("ispmon.app")

# ------------------------------------------------------------------------ app
store.init_db()
store.load_config()

app = Flask(__name__)
app.secret_key = STATE["secret_key"]
app.config.update(
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=to_bool(os.environ.get("ISPMON_COOKIE_SECURE")),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12), MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    JSON_SORT_KEYS=False,
)
if to_bool(os.environ.get("ISPMON_TRUST_PROXY")):
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

_login_fails = {}   # ip -> (count, first_ts, locked_until)
MAX_FAILS, FAIL_WINDOW, LOCK_SECONDS = 5, 600, 300


# ------------------------------------------------------------------ auth helpers
def current_user():
    name = session.get("user")
    u = STATE["users"].get(name) if name else None
    return (name, u) if u else (None, None)


def current_role():
    _, u = current_user()
    return u.get("role", "viewer") if u else None


def _panel_exists(pid):
    return pid in STATE.get("panels", {})


def current_panel():
    """Master can see all ('*') or act as a specific panel via ?panel= / X-Panel. Others are confined to own panel."""
    _, u = current_user()
    if not u:
        return None
    if u.get("role") == "master":
        req = None
        try:
            req = request
        except Exception:
            req = None
        if req:
            p = (req.args.get("panel") or req.headers.get("X-Panel") or "").strip()
            if not p and req.is_json:
                b = req.get_json(silent=True) or {}
                if isinstance(b, dict):
                    p = str(b.get("panel") or "").strip()
            if p and p != "*" and _panel_exists(p):
                return p
            saved = session.get("active_panel")
            if saved and saved != "*" and _panel_exists(saved):
                return saved
        return "*"
    p = str(u.get("panel") or store.DEFAULT_PANEL_ID)
    return p if _panel_exists(p) else store.DEFAULT_PANEL_ID


def panel_for_new_object(requested=None):
    """Panel to attach to a newly created object."""
    cp = current_panel()
    if cp and cp != "*":
        return cp
    p = str(requested or "").strip()
    if p and _panel_exists(p):
        return p
    return next(iter(STATE.get("panels", {}) or {store.DEFAULT_PANEL_ID: {}}))


def panel_ok(obj_panel):
    p = current_panel()
    return p == "*" or str(obj_panel or store.DEFAULT_PANEL_ID) == p


def router_visible(name):
    """Router exists and belongs to current user's panel scope."""
    r = STATE["routers"].get(name)
    if not r:
        return False
    return panel_ok(r.get("panel"))


def valid_brand_logo(value):
    """Accept only a small, real image data URL; never echo arbitrary markup into a src."""
    if not isinstance(value, str) or not value:
        return None
    m = LOGO_DATA_RE.match(value.strip())
    if not m:
        return None
    mime, payload = m.groups()
    try:
        raw = base64.b64decode(payload, validate=True)
    except Exception:
        return None
    if not raw or len(raw) > MAX_LOGO_BYTES or not raw.startswith(LOGO_MAGIC[mime]):
        return None
    return f"data:{mime};base64,{payload}"


def brand_state():
    """Effective name/logo for every rendered page (safe defaults for old configs)."""
    cp = None
    try:
        cp = current_panel()
    except Exception:
        cp = None
    settings = store.panel_settings(cp) if cp and cp != "*" else (STATE["settings"] or store.DEFAULT_SETTINGS)
    b = settings.get("brand")
    if not isinstance(b, dict):
        b = copy.deepcopy(store.DEFAULT_SETTINGS["brand"])
        settings["brand"] = b
    name = str(b.get("name") or "").strip()
    if not BRAND_NAME_RE.match(name):
        name = DEFAULT_BRAND_NAME
    logo = valid_brand_logo(b.get("logo")) or ""
    return {"name": name, "logo": logo}


def role_perms(role=None, user=None):
    """Effective permissions for a role/user. Master gets everything."""
    if user is None:
        _, user = current_user()
    role = role or ((user or {}).get("role") or "viewer")
    base = copy.deepcopy(store.DEFAULT_PERMS.get(role, store.DEFAULT_PERMS["viewer"]))
    if role == "master":
        return {"panels": list(store.PANELS), "actions": list(store.ACTIONS), "role": role}
    saved = (user or {}).get("perms") if isinstance((user or {}).get("perms"), dict) else {}
    panels = [x for x in saved.get("panels", base["panels"]) if x in store.PANELS] if isinstance(saved.get("panels"), list) else list(base["panels"])
    actions = [x for x in saved.get("actions", base["actions"]) if x in store.ACTIONS] if isinstance(saved.get("actions"), list) else list(base["actions"])
    # Admin panel access is configurable (master can grant/revoke panels one by one).
    # "master" panel is explicit opt-in and only meaningful when granted by a master user.
    if role == "admin":
        if isinstance(saved.get("panels"), list):
            # respect explicit saved choice
            if "master" not in saved.get("panels"):
                panels = [p for p in panels if p != "master"]
        else:
            # default admin permissions (no master panel unless granted)
            panels = [p for p in panels if p != "master"]
    if "dashboard" not in panels:
        panels.insert(0, "dashboard")
    return {"panels": panels, "actions": actions, "role": role}


def has_master_user():
    return any(v.get("role") == "master" for v in STATE["users"].values())


def can_panel(panel):
    _, u = current_user()
    if not u:
        return False
    if u.get("role") == "master":
        return True
    p = role_perms(u.get("role"), u)
    # Master panel is visible to admins ONLY when a master user explicitly granted it.
    # Initial setup uses the separate /setup-master page, never the admin sidebar.
    if panel == "master":
        return u.get("role") == "admin" and "master" in p["panels"]
    return panel in p["panels"]


def can_action(action):
    _, u = current_user()
    if not u:
        return False
    if u.get("role") == "master":
        return True
    p = role_perms(u.get("role"), u)
    return action in p["actions"]


def allowed_routers():
    """None = every router in current panel scope; otherwise explicit allowlist intersected with panel scope."""
    _, u = current_user()
    if not u:
        return set()
    cp = current_panel()
    panel_names = {n for n, r in STATE.get("routers", {}).items() if cp == "*" or r.get("panel") == cp}
    if u.get("role") == "master":
        # Master is never a router-limited account; panel scoping is enforced by panel_ok().
        return None
    r = u.get("routers") or []
    if r:
        return {str(x) for x in r if str(x) in panel_names}
    # No explicit router allowlist: panel_ok() enforces the tenant panel boundary.
    return None


def router_ok(name):
    """Router is visible to current panel AND allowed by per-user router restriction."""
    if not router_visible(name):
        return False
    a = allowed_routers()
    return a is None or name in a


def olt_visible(name):
    o = STATE["olts"].get(name)
    return bool(o) and panel_ok(o.get("panel"))


def _public_olt(n, o):
    return {"ip": o.get("ip",""), "brand": olt_mod.normalise_brand(o.get("brand")),
            "port": o.get("port", 161), "protocol": o.get("protocol","snmp"),
            "ssh_port": o.get("ssh_port", 22), "ssh_user": o.get("ssh_user",""),
            "desc": o.get("desc",""), "oids": o.get("oids",{}),
            "has_auth": bool(o.get("snmp_v3") or o.get("community")),
            "panel": o.get("panel", store.DEFAULT_PANEL_ID)}


# Pages / APIs that cover the whole network. A user limited to some routers never gets them.
FULL_ACCESS_ONLY = ("api_olt", "api_host", "api_onu", "page_olt", "page_hosts", "page_events", "api_events",
                    "api_system", "api_telegram", "api_settings", "page_settings", "api_branding",
                    "api_users", "api_user_edit", "api_audit", "api_config",
                    "page_backup", "api_backup", "page_acs", "api_acs")


def wants_json():
    return request.path.startswith("/api/")


def deny(code, message):
    if wants_json():
        return jsonify({"error": message}), code
    return render_template("error.html", code=code, message=message), code


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        name, _ = current_user()
        if not name:
            session.pop("user", None)
            if wants_json():
                return jsonify({"error": "Session expired - please sign in again"}), 401
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        return f(*a, **kw)
    return wrapper


def role_required(minimum):
    def deco(f):
        @wraps(f)
        @login_required
        def wrapper(*a, **kw):
            if ROLE_RANK.get(current_role(), 0) < ROLE_RANK[minimum]:
                return deny(403, f"This action needs the '{minimum}' role")
            return f(*a, **kw)
        return wrapper
    return deco


def action_required(action):
    def deco(f):
        @wraps(f)
        @login_required
        def wrapper(*a, **kw):
            if not can_action(action):
                return deny(403, "You do not have permission for this action")
            return f(*a, **kw)
        return wrapper
    return deco


def client_ip():
    return request.remote_addr or "-"


def log_audit(action, detail=""):
    panel = ""
    try:
        cp = current_panel()
        panel = "" if cp in (None, "*") else str(cp)
    except Exception:
        panel = ""
    store.audit(session.get("user"), client_ip(), action, detail, panel)


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def safe_next(target):
    if not target:
        return None
    p = urlparse(target)
    return target if not p.netloc and not p.scheme and target.startswith("/") and not target.startswith("//") else None


@app.before_request
def guard():
    if request.endpoint in (None, "static", "healthz"):
        return None
    store.reload_if_changed()
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(str(sent), expected):
            return deny(400, "Security token missing or expired - reload the page and try again")
    ep = request.endpoint or ""
    # panel-level permission (master panel / per-user panel access)
    if ep not in ("login", "logout", "page_account", "api_change_password", "healthz", "static"):
        name, _ = current_user()
        if name:
            panel = ENDPOINT_PANEL.get(ep)
            if panel and panel != "account":
                allowed = can_panel(panel)
                # Master panel can be granted separately; user-management APIs are usable from Master panel too.
                if not allowed and panel == "settings" and ep in ("api_users", "api_user_edit"):
                    allowed = can_panel("master")
                if not allowed and panel == "master":
                    allowed = can_panel("master")
                if not allowed:
                    return deny(403, "You do not have access to this panel")
    # Router-limited accounts are blocked from whole-network/global pages; router pages are filtered.
    if ep and ep.startswith(FULL_ACCESS_ONLY) and current_role() != "master" and allowed_routers() is not None:
        return deny(403, "Your account is limited to selected routers")
    try:
        cp = current_panel()
        store.scope_panel(cp if cp and cp != "*" else "")
    except Exception:
        pass
    if session.get("must_change") and ep not in ("page_account", "api_change_password", "logout", "login"):
        name, _ = current_user()
        if name:
            if wants_json():
                return jsonify({"error": "Change your password first"}), 403
            return redirect(url_for("page_account"))
    return None


@app.teardown_request
def _clear_scope(_exc=None):
    try:
        store.scope_panel("")
    except Exception:
        pass


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.context_processor
def inject():
    name, u = current_user()
    perms = role_perms((u or {}).get("role", "viewer"), u) if u else {"panels": [], "actions": []}
    role = (u or {}).get("role", "viewer")
    brand = brand_state()
    can_manage_master = role == "master"
    can_setup_master = role == "admin" and not has_master_user()
    panel = current_panel() or store.DEFAULT_PANEL_ID
    panel_name = (STATE.get("panels", {}).get(panel) or {}).get("name", "All panels") if panel != "*" else "All panels"
    return {"csrf_token": csrf_token, "app_version": __version__,
            "brand_name": brand["name"], "brand_logo": brand["logo"],
            "me": {"name": name, "role": role, "perms": perms, "panel": panel, "panel_name": panel_name},
            "panels": ([{"id": pid, "name": (p or {}).get("name", pid)} for pid, p in (STATE.get("panels") or {}).items()] if role == "master" else []),
            "current_panel": panel,
            "can_operate": can_action("operate") or ROLE_RANK.get(role, 0) >= 2,
            "scoped": allowed_routers() is not None,
            "is_admin": role in ("admin", "master"),
            "is_master": role == "master",
            "can_manage_master": can_manage_master,
            "can_setup_master": can_setup_master,
            "can_panel": can_panel,
            "can_action": can_action,
            "all_panels": list(store.PANELS),
            "all_actions": list(store.ACTIONS)}


@app.errorhandler(404)
def e404(_):
    return deny(404, "Page not found")


@app.errorhandler(405)
def e405(_):
    return deny(405, "Method not allowed")


@app.errorhandler(413)
def e413(_):
    return deny(413, "Request too large")


@app.errorhandler(500)
def e500(e):
    log.exception("unhandled error: %s", e)
    return deny(500, "Internal error - details are in logs/ispmon.log")


def body():
    d = request.get_json(silent=True)
    return d if isinstance(d, dict) else {}


# -------------------------------------------------------------------------- auth
@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user()[0] and request.method == "GET":
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        ip, now = client_ip(), time.time()
        cnt, first, locked = _login_fails.get(ip, (0, now, 0))
        if locked > now:
            flash(f"Too many failed attempts. Try again in {int((locked - now) // 60) + 1} min.", "error")
            return render_template("login.html"), 429
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = STATE["users"].get(username)
        ok = bool(user) and check_password_hash(user["password_hash"], password)
        if not user:
            check_password_hash(generate_password_hash("x"), password)  # equalise timing
        if ok:
            _login_fails.pop(ip, None)
            session.clear()
            session.permanent = True
            session["user"] = username
            session["csrf"] = secrets.token_urlsafe(32)
            session["must_change"] = password in WEAK_PASSWORDS
            log_audit("login", username)
            if session["must_change"]:
                return redirect(url_for("page_account"))
            return redirect(safe_next(request.args.get("next")) or url_for("dashboard"))
        if now - first > FAIL_WINDOW:
            cnt, first = 0, now
        cnt += 1
        _login_fails[ip] = (cnt, first, now + LOCK_SECONDS if cnt >= MAX_FAILS else 0)
        store.audit(username, ip, "login_failed", "")
        flash("Wrong username or password.", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.route("/logout")
def logout():
    if session.get("user"):
        log_audit("logout")
    session.clear()
    return redirect(url_for("login"))


@app.route("/healthz")
def healthz():
    now = time.time()
    stale = [k for k, v in engine.heartbeat.items() if now - v > 900]
    return (jsonify({"status": "degraded" if stale else "ok"}), 503 if stale else 200)


# ------------------------------------------------------------------------- pages
def page(template, **ctx):
    return render_template(template, **ctx)


@app.route("/")
@login_required
def dashboard():
    return page("dashboard.html")


@app.route("/pppoe")
@login_required
def page_pppoe():
    return page("pppoe.html")


@app.route("/interfaces")
@login_required
def page_interfaces():
    return page("interfaces.html")


@app.route("/health")
@login_required
def page_health():
    return page("health.html")


@app.route("/olt")
@login_required
def page_olt():
    return page("olt.html", brands=olt_mod.BRANDS,
                preset_brands=[b for b, p in oidbook.PRESETS.items() if p["cols"]])


@app.route("/hosts")
@login_required
def page_hosts():
    return page("hosts.html")


@app.route("/customer")
@role_required("operator")
def page_customer():
    return page("customer.html")


@app.route("/events")
@login_required
def page_events():
    return page("events.html")


@app.route("/settings")
@role_required("admin")
def page_settings():
    return page("settings.html")

@app.route("/master")
@role_required("admin")
def page_master():
    if not can_panel("master") and current_role() != "master":
        return deny(403, "You do not have access to Master panel")
    return page("master.html")


# One-time bootstrap: reachable only while NO master account exists.
# Deliberately not linked in the sidebar, so an admin cannot discover/use the Master panel.
@app.route("/setup-master")
@role_required("admin")
def page_setup_master():
    if has_master_user():
        return deny(410, "Master account already exists")
    return page("setup_master.html")


@app.route("/api/setup-master", methods=["POST"])
@role_required("admin")
def api_setup_master():
    if has_master_user():
        return jsonify({"error": "A master account already exists"}), 410
    d = body()
    name = str(d.get("username", "")).strip()
    pw = str(d.get("password", ""))
    if not USER_RE.match(name):
        return jsonify({"error": "Username: 3-32 letters, digits, . _ -"}), 400
    if name in STATE["users"]:
        return jsonify({"error": "That username already exists"}), 409
    if len(pw) < 8 or pw in WEAK_PASSWORDS:
        return jsonify({"error": "Password must be at least 8 characters and not a common one"}), 400
    STATE["users"][name] = {"password_hash": generate_password_hash(pw), "role": "master",
                            "created": int(time.time()), "routers": [], "panel": "*",
                            "perms": {"panels": list(store.PANELS), "actions": list(store.ACTIONS)}}
    store.save_config()
    log_audit("master_create", name)
    return jsonify({"status": "ok"})


@app.route("/api/panel/select", methods=["POST"])
@role_required("admin")
def api_panel_select():
    """Master switches between 'All panels' and one isolated panel for the whole session."""
    if current_role() != "master":
        return deny(403, "Only master can switch panels")
    pid = str(body().get("panel") or "*").strip()
    if pid != "*" and not _panel_exists(pid):
        return jsonify({"error": "Unknown panel"}), 400
    if pid == "*":
        session.pop("active_panel", None)
    else:
        session["active_panel"] = pid
    log_audit("panel_select", pid)
    return jsonify({"status": "ok", "panel": pid})


@app.route("/api/panels", methods=["GET", "POST"])
@role_required("admin")
def api_panels():
    if current_role() != "master":
        return deny(403, "Only master can manage panels")
    if request.method == "GET":
        out = []
        for pid, p in STATE.get("panels", {}).items():
            users = [u for u in STATE["users"].values() if u.get("panel") == pid]
            out.append({"id": pid, "name": p.get("name", pid), "created": p.get("created"),
                        "owner": p.get("owner", ""), "users": len(users),
                        "routers": sum(1 for r in STATE["routers"].values() if r.get("panel") == pid),
                        "olts": sum(1 for o in STATE["olts"].values() if o.get("panel") == pid),
                        "hosts": sum(1 for h in STATE["hosts"] if h.get("panel") == pid)})
        return jsonify(sorted(out, key=lambda x: x["name"].lower()))
    d = body()
    name = str(d.get("name", "")).strip()
    if not NAME_RE.match(name):
        return jsonify({"error": "Panel name: 1-48 letters, digits, space . _ - @ ( )"}), 400
    pid = str(d.get("id") or "").strip().lower() or re.sub(r'[^a-z0-9._-]+', '-', name.lower()).strip('-')[:32] or uuid.uuid4().hex[:8]
    if not re.fullmatch(r'[A-Za-z0-9_.-]{2,48}', pid):
        return jsonify({"error": "Panel id: 2-48 letters, digits, . _ -"}), 400
    if pid in STATE.get("panels", {}):
        return jsonify({"error": "Panel already exists"}), 409
    STATE.setdefault("panels", {})[pid] = {"name": name, "created": int(time.time()), "owner": ""}
    store.save_config()
    log_audit("panel_create", f"{pid} ({name})")
    return jsonify({"status": "ok", "id": pid})


@app.route("/api/panels/<pid>", methods=["DELETE"])
@role_required("admin")
def api_panel_delete(pid):
    if current_role() != "master":
        return deny(403, "Only master can manage panels")
    p = STATE.get("panels", {}).get(pid)
    if not p:
        return jsonify({"error": "Panel not found"}), 404
    if len(STATE.get("panels", {})) <= 1:
        return jsonify({"error": "At least one panel must remain"}), 400
    # Move resources to default/first remaining panel? safer to block if has data.
    has = any(u.get('panel')==pid for u in STATE['users'].values()) or any(r.get('panel')==pid for r in STATE['routers'].values()) or any(o.get('panel')==pid for o in STATE['olts'].values()) or any(h.get('panel')==pid for h in STATE['hosts'])
    if has:
        return jsonify({"error": "Panel has users/data. Move or delete them first."}), 400
    STATE['panels'].pop(pid, None)
    store.save_config()
    log_audit('panel_delete', pid)
    return jsonify({"status": "ok"})


@app.route("/api/master/summary")
@role_required("admin")
def api_master_summary():
    """Counts used by the master panel; only users with Master panel access may read it."""
    if not can_panel("master") and current_role() != "master":
        return deny(403, "You do not have access to Master panel")
    master = current_role() == "master"
    visible = [u for u in STATE["users"].values() if master or u.get("role") != "master"]
    panels = STATE.get("panels", {})
    p = current_panel()
    routers = [r for r in STATE["routers"].values() if p == '*' or r.get('panel') == p]
    return jsonify({
        "users": len(visible),
        "admins": sum(1 for u in visible if u.get("role") == "admin"),
        "routers": len(routers),
        "panels": len(panels),
    })



@app.route("/account")
@login_required
def page_account():
    return page("account.html")


# --------------------------------------------------------------------- dashboard
@app.route("/api/summary")
@login_required
def api_summary():
    allowed = allowed_routers()
    return jsonify(engine.summary(allowed, panel=current_panel(),
                                  full=(allowed is None or current_role() == "master")))


@app.route("/api/topsites")
@login_required
def api_topsites():
    hours = {6: 6, 24: 24, 168: 168}.get(to_int(request.args.get("hours"), 24), 24)
    cp = current_panel()
    d = topsites_mod.top(hours, allowed_routers(), panel=cp)
    d["enabled"] = bool(store.panel_settings(cp)["topsites"]["enabled"])
    return jsonify(d)


@app.route("/api/events")
@login_required
def api_events():
    limit = max(1, min(500, to_int(request.args.get("limit"), 50)))
    cat, level = request.args.get("category", ""), request.args.get("level", "")
    cp = current_panel()
    q, args = "SELECT id,ts,category,level,title,message,delivered,error,COALESCE(panel,'') panel FROM alert_log WHERE 1=1", []
    if cp != "*":
        q += " AND (panel=? OR ((panel='' OR panel IS NULL) AND ?=?))"
        args.extend([cp, cp, store.DEFAULT_PANEL_ID])
    if cat:
        q += " AND category=?"
        args.append(cat)
    if level:
        q += " AND level=?"
        args.append(level)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with store.db() as c:
        rows = [dict(r) for r in c.execute(q, args)]
    return jsonify({"rows": rows, "stats": ALERTS.stats})


@app.route("/api/system")
@login_required
def api_system():
    now = time.time()
    try:
        db_size = os.path.getsize(store.DB_FILE)
    except OSError:
        db_size = 0
    cp = current_panel()
    routers = [r for r in STATE["routers"].values() if cp == "*" or r.get("panel") == cp]
    olts = [o for o in STATE["olts"].values() if cp == "*" or o.get("panel") == cp]
    hosts = [h for h in STATE["hosts"] if cp == "*" or h.get("panel") == cp]
    users = [u for u in STATE["users"].values()
             if (cp == "*" or u.get("panel") == cp) and (current_role() == "master" or u.get("role") != "master")]
    tg = store.panel_telegram(cp) if cp and cp != "*" else STATE["telegram"]
    return jsonify({
        "version": __version__, "python": platform.python_version(), "uptime_s": int(now - engine.STARTED_AT),
        "db_size": db_size, "server_time": int(now),
        "counts": {"routers": len(routers), "olts": len(olts), "hosts": len(hosts), "users": len(users)},
        "workers": {k: int(now - v) for k, v in engine.heartbeat.items()},
        "telegram": {**ALERTS.stats, "enabled": bool(tg["enabled"])},
    })


# ------------------------------------------------------------------------- PPPoE
@app.route("/api/pppoe")
@login_required
def api_pppoe():
    routers, allowed = {}, allowed_routers()
    for name in STATE["routers"]:
        if not router_ok(name):
            continue
        st = engine.router_status.get(name, {})
        routers[name] = {k: st.get(k) for k in ("reachable", "error", "pppoe_error", "updated", "identity", "version",
                                                "uptime", "cpu_load", "mem_used_pct", "board")}
    upd = max([v["updated"] or 0 for v in routers.values()] or [0])
    onus = engine.onu_by_username(current_panel())
    rows = [{**r, "onu": onus.get(r["username"].lower())} for r in engine.pppoe_flat() if r["router"] in routers]
    return jsonify({"updated": upd, "routers": routers, "rows": rows})


@app.route("/api/pppoe/refresh", methods=["POST"])
@action_required("operate")
def api_pppoe_refresh():
    engine.run_async(engine.poll_pppoe)
    return jsonify({"status": "started"})


@app.route("/api/pppoe/history")
@login_required
def api_pppoe_history():
    hours = max(1, min(720, to_int(request.args.get("hours"), 24)))
    since = int(time.time()) - hours * 3600
    bucket = max(60, hours * 3600 // 240)
    cp = current_panel()
    with store.db() as c:
        if cp == "*":
            rows = c.execute(
                "SELECT (ts/?)*? AS t, router, AVG(online) o, AVG(offline) f FROM pppoe_stats WHERE ts>=? GROUP BY t, router",
                (bucket, bucket, since)).fetchall()
        else:
            rows = c.execute(
                "SELECT (ts/?)*? AS t, router, AVG(online) o, AVG(offline) f FROM pppoe_stats "
                "WHERE ts>=? AND (panel=? OR panel='' OR panel IS NULL) GROUP BY t, router",
                (bucket, bucket, since, cp)).fetchall()
    agg = {}
    for r in rows:
        if not router_ok(r["router"]):
            continue
        a = agg.setdefault(r["t"], [0.0, 0.0])
        a[0] += r["o"]
        a[1] += r["f"]
    return jsonify([{"t": t, "online": round(v[0]), "offline": round(v[1])} for t, v in sorted(agg.items())])


def _csv_safe(v):
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


@app.route("/api/pppoe/export.csv")
@login_required
def api_pppoe_export():
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Router", "Username", "Customer", "Status", "Service", "Profile", "IP address", "Caller ID", "Session uptime", "Comment", "ONU", "ONU status", "ONU MAC", "ONU Rx dBm", "ONU Tx dBm"])
    onus = engine.onu_by_username(current_panel())
    for r in engine.pppoe_flat():
        if not router_ok(r["router"]):
            continue
        o = onus.get(r["username"].lower()) or {}
        w.writerow([_csv_safe(x) for x in (r["router"], r["username"], o.get("customer", ""), r["status"], r["service"], r["profile"],
                                           r["address"], r["caller_id"], r["uptime"], r["comment"],
                                           o.get("key", ""), o.get("status", ""), o.get("mac", ""), o.get("rx", ""), o.get("tx", ""))])
    fn = time.strftime("pppoe-users-%Y%m%d-%H%M.csv")
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename={fn}"})


@app.route("/api/pppoe/disconnect", methods=["POST"])
@action_required("disconnect")
def api_pppoe_disconnect():
    d = body()
    router, user = d.get("router", ""), d.get("username", "")
    info = STATE["routers"].get(router)
    if not info or not user or not router_ok(router):
        return jsonify({"error": "Router or user not found"}), 404
    try:
        n = mikrotik.disconnect_user(info, user)
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": f"Router refused: {e}"}), 502
    log_audit("pppoe_disconnect", f"{user}@{router}")
    engine.run_async(engine.poll_pppoe)
    return jsonify({"status": "ok", "removed": n})


@app.route("/api/torch/<router>")
@action_required("torch")
def api_torch_iface(router):
    if not router_ok(router):
        return jsonify({"error": "Router not found"}), 404
    name = request.args.get("iface", "")
    if request.args.get("start"):
        log_audit("torch_iface", f"{name}@{router}")
    try:
        return jsonify(engine.torch_iface(router, name))
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    except Exception as e:  # noqa: BLE001
        log.exception("interface torch failed")
        return jsonify({"error": f"Torch failed: {str(e)[:200]}"}), 502


@app.route("/api/customer/<router>/<username>")
@action_required("torch")
def api_customer(router, username):
    if not router_ok(router):
        return jsonify({"error": "Router not found"}), 404
    if request.args.get("start"):
        log_audit("torch", f"{username}@{router}")
    try:
        return jsonify(engine.torch_user(router, username))
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    except Exception as e:  # noqa: BLE001
        log.exception("torch failed")
        return jsonify({"error": f"Torch failed: {e}"}), 500


# -------------------------------------------------------------------- interfaces
@app.route("/api/interfaces")
@login_required
def api_ifaces():
    return jsonify({k: v for k, v in engine.iface_cache.items() if router_ok(k)})


@app.route("/api/interfaces/refresh", methods=["POST"])
@action_required("operate")
def api_ifaces_refresh():
    engine.run_async(engine.poll_ifaces)
    return jsonify({"status": "started"})


@app.route("/api/interfaces/mute", methods=["POST"])
@action_required("operate")
def api_iface_mute():
    d = body()
    key = f"{d.get('router', '')}|{d.get('name', '')}"
    if not d.get("router") or not d.get("name"):
        return jsonify({"error": "router and name required"}), 400
    if not router_ok(d.get("router")):
        return jsonify({"error": "Router not found"}), 404
    cp = current_panel()
    muted = set(store.muted_ifaces(cp))
    (muted.add if to_bool(d.get("muted", True)) else muted.discard)(key)
    if cp and cp != "*":
        store.get_panel(cp)["muted_ifaces"] = sorted(muted)
    else:
        STATE["muted_ifaces"] = sorted(muted)
    store.save_config()
    for r in engine.iface_cache.get(d["router"], {}).get("rows", []):
        if r["name"] == d["name"]:
            r["muted"] = key in muted
    return jsonify({"status": "ok"})


RANGES = {"15m": 900, "1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}


@app.route("/api/graph/<router>/<path:iface>")
@login_required
def api_graph(router, iface):
    if not router_ok(router):
        return jsonify({"error": "Router not found"}), 404
    rng = request.args.get("range", "24h")
    span = RANGES.get(rng, 86400)
    now = int(time.time())
    cp = current_panel()
    with store.db() as c:
        if cp == "*":
            rows = c.execute("SELECT rx,tx,timestamp FROM iface_history WHERE router=? AND iface=? AND timestamp>=? "
                             "ORDER BY timestamp", (router, iface, now - span - 600)).fetchall()
        else:
            rows = c.execute("SELECT rx,tx,timestamp FROM iface_history WHERE router=? AND iface=? AND timestamp>=? "
                             "AND (panel=? OR panel='' OR panel IS NULL) ORDER BY timestamp",
                             (router, iface, now - span - 600, cp)).fetchall()
    bucket = max(60, span // 400)
    buckets, prev = {}, None
    for r in rows:
        if prev and r["timestamp"] > prev["timestamp"]:
            dt = r["timestamp"] - prev["timestamp"]
            if r["rx"] >= prev["rx"] and r["tx"] >= prev["tx"] and dt <= 1800 and r["timestamp"] >= now - span:
                b = r["timestamp"] // bucket * bucket
                rx, tx = (r["rx"] - prev["rx"]) * 8 / dt / 1e6, (r["tx"] - prev["tx"]) * 8 / dt / 1e6
                a = buckets.setdefault(b, [0, 0.0, 0.0, 0.0, 0.0])   # n, sum rx, sum tx, max rx, max tx
                a[0] += 1
                a[1] += rx
                a[2] += tx
                a[3] = max(a[3], rx)
                a[4] = max(a[4], tx)
        prev = r
    pts = [{"t": b, "rx": round(a[1] / a[0], 3), "tx": round(a[2] / a[0], 3),
            "rx_max": round(a[3], 3), "tx_max": round(a[4], 3)} for b, a in sorted(buckets.items())]
    speed = next((r["speed"] for r in engine.iface_cache.get(router, {}).get("rows", []) if r["name"] == iface), None)
    stats = {}
    for k in ("rx", "tx"):
        vals = [p[k] for p in pts]
        stats[k] = {"cur": vals[-1] if vals else 0, "avg": round(sum(vals) / len(vals), 3) if vals else 0,
                    "max": max([p[k + "_max"] for p in pts] or [0])}
    return jsonify({"range": rng, "bucket": bucket, "points": pts, "stats": stats, "speed": speed})


# ------------------------------------------------------------------------ health
@app.route("/api/health/<router>")
@login_required
def api_health(router):
    info = STATE["routers"].get(router)
    if not info or not router_ok(router):
        return jsonify({"error": "Router not found"}), 404
    try:
        return jsonify(mikrotik.fetch_health(info))
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": f"Could not read router: {e}"}), 502


# ---------------------------------------------------------------------- routers
def _public_router(n, r):
    return {"name": n, "ip": r["ip"], "port": r.get("port", 8728), "user": r["user"], "ssl": bool(r.get("ssl")),
            "ssh_port": r.get("ssh_port", 22), "tg_alerts": r.get("tg_alerts", True),
            "tg_chat_id": r.get("tg_chat_id", ""), "panel": r.get("panel", store.DEFAULT_PANEL_ID)}


@app.route("/api/routers", methods=["GET", "POST", "DELETE"])
@login_required
def api_routers():
    if request.method == "GET":
        out = {}
        for n, r in STATE["routers"].items():
            if not router_ok(n):
                continue
            st = engine.router_status.get(n, {})
            out[n] = {**_public_router(n, r), "reachable": st.get("reachable"), "error": st.get("error", ""),
                      "version": st.get("version", ""), "identity": st.get("identity", ""),
                      "pppoe_error": st.get("pppoe_error", ""), "uptime": st.get("uptime", ""), "cpu_load": st.get("cpu_load"),
                      "mem_used_pct": st.get("mem_used_pct")}
        return jsonify(out)
    if ROLE_RANK.get(current_role(), 0) < 3:
        return deny(403, "Only admins can change routers")
    d = body()
    name = str(d.get("name", "")).strip()
    if name in STATE["routers"] and not router_ok(name):
        return deny(403, "You do not have access to this router")
    # Router-limited admins can only manage routers they were granted; cannot add new routers.
    if allowed_routers() is not None:
        if request.method == "DELETE" and not router_ok(name):
            return deny(403, "You do not have access to this router")
        if request.method == "POST" and name and name not in STATE["routers"]:
            return deny(403, "Router-limited accounts cannot add new routers")
        if request.method == "POST" and name in STATE["routers"] and not router_ok(name):
            return deny(403, "You do not have access to this router")
    if request.method == "POST":
        ip, user = str(d.get("ip", "")).strip(), str(d.get("user", "")).strip()
        port = to_int(d.get("port"), 8728)
        if not NAME_RE.match(name):
            return jsonify({"error": "Name: 1-48 letters, digits, space . _ - @ ( )"}), 400
        if not valid_host(ip):
            return jsonify({"error": "IP / hostname is not valid"}), 400
        if not user:
            return jsonify({"error": "Username is required"}), 400
        if not valid_port(port):
            return jsonify({"error": "API port must be 1-65535"}), 400
        old = STATE["routers"].get(name, {})
        pw = d.get("pass", "")
        ssh_port = to_int(d.get("ssh_port"), old.get("ssh_port", 22))
        if not valid_port(ssh_port):
            return jsonify({"error": "SSH port must be 1-65535"}), 400
        tg_chat = str(d.get("tg_chat_id", old.get("tg_chat_id", "")) or "").strip()
        if tg_chat and not re.fullmatch(r"-?\d{3,20}|@[A-Za-z0-9_]{4,64}", tg_chat):
            return jsonify({"error": "Telegram chat ID looks wrong (e.g. -1001234567890 or @channel)"}), 400
        cp = current_panel()
        if current_role() == "master":
            panel = str(d.get("panel") or old.get("panel") or (cp if cp != "*" else "") or store.DEFAULT_PANEL_ID)
        else:
            panel = cp
        if panel not in STATE.get("panels", {}):
            return jsonify({"error": "Unknown panel"}), 400
        STATE["routers"][name] = {"ip": ip, "port": port, "user": user, "ssh_port": ssh_port,
                                  "pass": pw if pw != "" else old.get("pass", ""), "ssl": to_bool(d.get("ssl")),
                                  "tg_alerts": to_bool(d.get("tg_alerts", old.get("tg_alerts", True))),
                                  "tg_chat_id": tg_chat, "panel": panel}
        if old.get("ssh_hostkey") and old.get("ip") == ip and old.get("ssh_port", 22) == ssh_port and not d.get("reset_hostkey"):
            STATE["routers"][name]["ssh_hostkey"] = old["ssh_hostkey"]
        store.save_config()
        log_audit("router_save", f"{name} {ip}:{port}")
        engine.run_async(engine.poll_pppoe)
        engine.run_async(engine.poll_ifaces)
        return jsonify({"status": "ok", "updated": bool(old)})
    if name not in STATE["routers"] or not router_ok(name):
        return jsonify({"error": "Router not found"}), 404
    STATE["routers"].pop(name)
    for cache in (engine.pppoe_cache, engine.router_status, engine.iface_cache):
        cache.pop(name, None)
    store.save_config()
    log_audit("router_delete", name)
    return jsonify({"status": "ok"})


@app.route("/api/routers/test", methods=["POST"])
@role_required("admin")
def api_router_test():
    d = body()
    saved = STATE["routers"].get(str(d.get("name", "")).strip(), {})
    if saved and not router_ok(str(d.get("name", "")).strip()):
        return deny(403, "You do not have access to this router")
    info = {"ip": str(d.get("ip") or saved.get("ip", "")).strip(), "user": str(d.get("user") or saved.get("user", "")),
            "pass": d.get("pass") or saved.get("pass", ""), "port": to_int(d.get("port"), saved.get("port", 8728)),
            "ssl": to_bool(d.get("ssl", saved.get("ssl"))), "ssh_port": to_int(d.get("ssh_port"), saved.get("ssh_port", 22)),
            "ssh_hostkey": saved.get("ssh_hostkey", "")}
    if not valid_host(info["ip"]) or not info["user"]:
        return jsonify({"error": "Enter IP and username first"}), 400
    try:
        with mikrotik.session(info) as api:
            res = (api.get_resource("/system/resource").get() or [{}])[0]
            ident = (api.get_resource("/system/identity").get() or [{}])[0].get("name", "")
        return jsonify({"status": "ok", "identity": ident, "version": res.get("version", ""),
                        "board": res.get("board-name", "")})
    except Exception as e:  # noqa: BLE001
        msg = str(e)
        hint = "Check that /ip service api is enabled and the user has API + read policy."
        if "invalid user" in msg.lower() or "cannot log in" in msg.lower():
            hint = "Wrong username or password."
        return jsonify({"error": msg, "hint": hint}), 502


# -------------------------------------------------------------------------- OLTs
@app.route("/api/olts", methods=["GET", "POST", "DELETE"])
@login_required
def api_olts():
    if request.method == "GET":
        return jsonify({n: _public_olt(n, o) for n, o in STATE["olts"].items() if olt_visible(n)})
    if ROLE_RANK.get(current_role(), 0) < 3:
        return deny(403, "Only admins can change OLTs")
    d = body()
    name = str(d.get("name", "")).strip()
    if request.method == "POST":
        ip = str(d.get("ip", "")).strip()
        port = to_int(d.get("port"), 161)
        if not NAME_RE.match(name):
            return jsonify({"error": "Name: 1-48 letters, digits, space . _ - @ ( )"}), 400
        if not valid_host(ip):
            return jsonify({"error": "IP / hostname is not valid"}), 400
        if not valid_port(port):
            return jsonify({"error": "SNMP port must be 1-65535"}), 400
        old = STATE["olts"].get(name, {})
        if old and not olt_visible(name):
            return deny(403, "You do not have access to this OLT")
        comm = str(d.get("community", "")).strip()
        oids, err = _clean_oids(d.get("oids"))
        if err:
            return jsonify({"error": err}), 400
        if current_role() == "master":
            panel = str(d.get("panel") or old.get("panel") or panel_for_new_object(""))
        else:
            panel = current_panel()
        if panel not in STATE.get("panels", {}):
            return jsonify({"error": "Unknown panel"}), 400
        STATE["olts"][name] = {"ip": ip, "brand": olt_mod.normalise_brand(d.get("brand")), "protocol": "snmp",
                               "port": port, "community": comm or old.get("community", "public"), "oids": oids,
                               "panel": panel}
        store.save_config()
        log_audit("olt_save", f"{name} {ip}")
        engine.run_async(engine.poll_olts)
        return jsonify({"status": "ok"})
    if name not in STATE["olts"] or not olt_visible(name):
        return jsonify({"error": "OLT not found"}), 404
    STATE["olts"].pop(name)
    engine.olt_cache.pop(name, None)
    store.save_config()
    log_audit("olt_delete", name)
    return jsonify({"status": "ok"})


OID_RE = re.compile(r"^\.?\d+(\.\d+){2,}$")


def _clean_oids(raw):
    """Validate the optional per-OLT custom OIDs: {"rx": {"oid": "...", "scale": 0.1}, ...}."""
    out = {}
    if not raw:
        return out, None
    if not isinstance(raw, dict):
        return None, "Custom OIDs are not valid"
    for col, spec in raw.items():
        if col not in olt_mod.CUSTOM_COLUMNS:
            return None, f"Unknown OID field: {col}"
        spec = spec if isinstance(spec, dict) else {"oid": spec}
        oid = str(spec.get("oid", "")).strip()
        if not oid:
            continue
        if not OID_RE.match(oid):
            return None, f"{col}: '{oid}' is not a numeric OID (example 1.3.6.1.4.1.3320.101.10.5.1.5)"
        scale = spec.get("scale")
        if scale in (None, ""):
            scale = None
        else:
            try:
                scale = float(scale)
            except (TypeError, ValueError):
                return None, f"{col}: scale must be a number (e.g. 0.1)"
            if not 0 < scale <= 1000:
                return None, f"{col}: scale must be between 0 and 1000"
        rec = {"oid": oid.strip("."), "scale": scale}
        if spec.get("index") in ("suffix", "first"):
            rec["index"] = spec["index"]
        if col == "status":
            try:
                rec["online"] = sorted({int(x) for x in (spec.get("online") or [])})
            except (TypeError, ValueError):
                return None, "status: online values must be whole numbers (e.g. 1,3)"
        out[col] = rec
    return out, None


@app.route("/api/olt")
@login_required
def api_olt():
    out = {}
    for n, o in STATE["olts"].items():
        if not olt_visible(n):
            continue
        c = engine.olt_cache.get(n, {"reachable": None, "error": "", "rows": [], "updated": 0, "sysname": "",
                                     "uptime_s": 0, "warnings": []})
        onus = c.get("onus", [])
        rows = c.get("rows", [])
        out[n] = {**{k: v for k, v in c.items() if k != "onus"}, "ip": o["ip"], "port": o.get("port", 161),
                  "brand": olt_mod.normalise_brand(o.get("brand")), "oids": o.get("oids", {}),
                  "pon_up": sum(r["status"] != "DOWN" for r in rows), "pon_down": sum(r["status"] == "DOWN" for r in rows),
                  "onu_online": sum(x["status"] == "ONLINE" for x in onus),
                  "onu_offline": sum(x["status"] != "ONLINE" for x in onus),
                  "panel": o.get("panel", store.DEFAULT_PANEL_ID)}
    return jsonify(out)


@app.route("/api/olt/<name>/onus")
@login_required
def api_olt_onus(name):
    if name not in STATE["olts"] or not olt_visible(name):
        return jsonify({"error": "OLT not found"}), 404
    return jsonify({"updated": (engine.olt_cache.get(name) or {}).get("updated", 0), "onus": engine.onu_list(name)})


@app.route("/api/olt/<name>/onus.csv")
@login_required
def api_olt_onus_csv(name):
    if name not in STATE["olts"] or not olt_visible(name):
        return jsonify({"error": "OLT not found"}), 404
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["OLT", "PON", "ONU", "Status", "Customer", "PPPoE username", "PPPoE status", "MAC", "Rx dBm", "Tx dBm",
                "Temp C", "Voltage V", "Distance m", "Note"])
    for o in engine.onu_list(name):
        w.writerow([_csv_safe(x) for x in (name, o["port"], o["onu"], o["status"], o["customer"], o["username"],
                                           (o["pppoe"] or {}).get("status", ""), o["mac_shown"],
                                           o["rx"], o["tx"], o["temp"], o["volt"], o["dist"], o["note"])])
    fn = time.strftime(f"onus-{re.sub(r'[^A-Za-z0-9_-]', '_', name)}-%Y%m%d-%H%M.csv")
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename={fn}"})


@app.route("/api/onu", methods=["POST"])
@action_required("edit_onu")
def api_onu_save():
    d = body()
    olt, key = str(d.get("olt", "")), str(d.get("key", ""))
    if olt not in STATE["olts"] or not olt_visible(olt) or not key or len(key) > 80:
        return jsonify({"error": "ONU not found"}), 404
    customer, note = str(d.get("customer", "")).strip()[:80], str(d.get("note", "")).strip()[:200]
    mac_in = str(d.get("mac", "")).strip()
    mac = olt_mod.norm_mac(mac_in) if mac_in else ""
    if mac_in and not mac:
        return jsonify({"error": "MAC address is not valid (example AA:BB:CC:DD:EE:FF)"}), 400
    username = str(d.get("username", "")).strip()[:64]
    rk = f"{olt}|{key}"
    if customer or note or mac or username:
        STATE["onus"][rk] = {"customer": customer, "mac": mac, "note": note, "username": username}
    else:
        STATE["onus"].pop(rk, None)
    store.save_config()
    log_audit("onu_save", f"{olt} {key} {customer} {username}")
    return jsonify({"status": "ok"})


DETECT_JOBS = {}


def _detect_worker(name, info):
    job = DETECT_JOBS[name]
    try:
        job["result"] = olt_mod.autodetect(dict(info))
        job["state"] = "done"
    except Exception as e:
        job["error"] = str(e) or e.__class__.__name__
        job["state"] = "error"
    job["finished"] = time.time()


@app.route("/api/olt/autodetect", methods=["POST"])
@role_required("admin")
def api_olt_autodetect():
    name = str(body().get("name", ""))
    info = STATE["olts"].get(name)
    if not info or not olt_visible(name):
        return jsonify({"error": "OLT not found"}), 404
    job = DETECT_JOBS.get(name)
    if not job or job["state"] != "running":      # big OLTs take a while: run in the background
        DETECT_JOBS[name] = {"state": "running", "started": time.time()}
        threading.Thread(target=_detect_worker, args=(name, info), daemon=True).start()
        log_audit("olt_autodetect", name)
    return jsonify({"status": "started"})


@app.route("/api/olt/autodetect/<name>")
@role_required("admin")
def api_olt_autodetect_status(name):
    if name not in STATE["olts"] or not olt_visible(name):
        return jsonify({"error": "OLT not found"}), 404
    job = DETECT_JOBS.get(name)
    if not job:
        return jsonify({"state": "idle"})
    return jsonify({**job, "elapsed": int((job.get("finished") or time.time()) - job["started"])})


@app.route("/api/olt/oidbook")
@login_required
def api_olt_oidbook():
    """Which OIDs are built in per brand (from the vendor MIB files) and where they came from."""
    return jsonify(oidbook.catalogue())


@app.route("/api/olt/mibscan", methods=["POST"])
@role_required("admin")
def api_olt_mibscan():
    """Read uploaded MIB text and suggest the ONU columns. Nothing is saved: the admin confirms in the UI."""
    d = body()
    files = d.get("files")
    if not isinstance(files, list) or not files or len(files) > 8:
        return jsonify({"error": "Choose one to eight MIB files"}), 400
    texts = []
    for f in files:
        t = f.get("text") if isinstance(f, dict) else None
        if not isinstance(t, str) or not t.strip():
            return jsonify({"error": "A MIB file is empty or not text"}), 400
        texts.append(t)
    family = olt_mod.normalise_brand(d.get("brand")).split()[-1].lower() if d.get("brand") else ""
    try:
        res = mibscan.scan(texts, family=family if family in ("epon", "gpon") else "")
    except Exception as e:  # noqa: BLE001 - a malformed MIB must not become a 500
        return jsonify({"error": f"Could not read this MIB: {e}"}), 400
    if not res["objects"]:
        return jsonify({"error": "No SNMP objects found - is this a MIB text file?"}), 400
    log_audit("olt_mibscan", f"{res['vendor'] or res['enterprise']} {res['objects']} objects")
    return jsonify(res)


@app.route("/api/olt/oids", methods=["POST"])
@role_required("admin")
def api_olt_oids():
    d = body()
    name = str(d.get("name", ""))
    if name not in STATE["olts"] or not olt_visible(name):
        return jsonify({"error": "OLT not found"}), 404
    oids, err = _clean_oids(d.get("oids"))
    if err:
        return jsonify({"error": err}), 400
    STATE["olts"][name]["oids"] = oids
    store.save_config()
    log_audit("olt_oids", name)
    engine.run_async(engine.poll_olts)
    return jsonify({"status": "ok"})


@app.route("/api/onus/import", methods=["POST"])
@action_required("edit_onu")
def api_onus_import():
    """Bulk customer mapping. CSV columns: onu, customer, username, mac, note (header row optional)."""
    d = body()
    olt = str(d.get("olt", ""))
    if olt not in STATE["olts"] or not olt_visible(olt):
        return jsonify({"error": "OLT not found"}), 404
    known = {o["key"].lower(): o["key"] for o in (engine.olt_cache.get(olt) or {}).get("onus", [])}
    saved, bad = 0, []
    for i, row in enumerate(csv.reader(io.StringIO(str(d.get("csv", "")).lstrip("\ufeff"))), 1):
        row = [c.strip() for c in row] + [""] * 5
        if not any(row[:5]) or (i == 1 and row[0].lower() in ("onu", "onu id", "key")):
            continue
        key = known.get(row[0].lower())
        mac = olt_mod.norm_mac(row[3]) if row[3] else ""
        if not key:
            bad.append(f"line {i}: ONU '{row[0]}' not found on {olt}")
        elif row[3] and not mac:
            bad.append(f"line {i}: MAC '{row[3]}' is not valid")
        else:
            STATE["onus"][f"{olt}|{key}"] = {"customer": row[1][:80], "username": row[2][:64], "mac": mac, "note": row[4][:200]}
            saved += 1
    if saved:
        store.save_config()
        log_audit("onu_import", f"{olt} {saved} rows")
    return jsonify({"saved": saved, "errors": bad[:20], "error_count": len(bad)})


@app.route("/api/onus/suggest")
@role_required("operator")
def api_onus_suggest():
    olt = request.args.get("olt", "")
    if olt not in STATE["olts"] or not olt_visible(olt):
        return jsonify({"error": "OLT not found"}), 404
    return jsonify({"rows": engine.link_suggestions(olt)})


@app.route("/api/onus/link", methods=["POST"])
@action_required("edit_onu")
def api_onus_link():
    """Save confirmed ONU <-> PPPoE links. Other saved details of the ONU (MAC, note) are kept."""
    d = body()
    olt = str(d.get("olt", ""))
    if olt not in STATE["olts"] or not olt_visible(olt):
        return jsonify({"error": "OLT not found"}), 404
    known = {o["key"] for o in (engine.olt_cache.get(olt) or {}).get("onus", [])}
    n = 0
    for it in (d.get("links") or [])[:2000]:
        key, user = str(it.get("key", "")), str(it.get("username", "")).strip()[:64]
        if key not in known or not user:
            continue
        rec = STATE["onus"].setdefault(f"{olt}|{key}", {"customer": "", "mac": "", "note": "", "username": ""})
        rec["username"] = user
        if not rec.get("customer"):
            rec["customer"] = str(it.get("customer", "")).strip()[:80]
        n += 1
    if n:
        store.save_config()
        log_audit("onu_link", f"{olt} {n} links")
    return jsonify({"saved": n})


@app.route("/api/onus/template")
@role_required("operator")
def api_onus_template():
    """CSV prefilled with this OLT's ONUs, to fill customer/username in Excel and import again."""
    olt = request.args.get("olt", "")
    if olt not in STATE["olts"] or not olt_visible(olt):
        return jsonify({"error": "OLT not found"}), 404
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["onu", "customer", "username", "mac", "note"])
    for o in engine.onu_list(olt):
        w.writerow([_csv_safe(x) for x in (o["key"], o["customer"], o["username"], o["mac_shown"], o["note"])])
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=onu-import-template.csv"})


@app.route("/api/olt/explore", methods=["POST"])
@role_required("admin")
def api_olt_explore():
    d = body()
    name = str(d.get("name", ""))
    info = STATE["olts"].get(name)
    oid = str(d.get("oid", "")).strip()
    if not info or not olt_visible(name):
        return jsonify({"error": "OLT not found"}), 404
    if not OID_RE.match(oid):
        return jsonify({"error": "Enter a numeric OID, e.g. 1.3.6.1.4.1.3320.101.10"}), 400
    try:
        rows = olt_mod.explore(info, oid.strip("."))
    except Exception as e:
        return jsonify({"error": str(e) or e.__class__.__name__}), 502
    log_audit("olt_explore", f"{d.get('name')} {oid}")
    return jsonify({"rows": rows, "truncated": len(rows) >= 300})


@app.route("/api/olt/refresh", methods=["POST"])
@app.route("/api/olt/refresh/<name>", methods=["POST"])
@action_required("operate")
def api_olt_refresh(name=None):
    if name and (name not in STATE["olts"] or not olt_visible(name)):
        return jsonify({"error": "OLT not found"}), 404
    engine.run_async(engine.poll_olts)
    return jsonify({"status": "started"})


# ------------------------------------------------------------------------- hosts
def _host_from(d, existing=None):
    name, ip = str(d.get("name", "")).strip(), str(d.get("ip", "")).strip()
    typ = d.get("type", "icmp")
    port = to_int(d.get("port"), 0)
    if not NAME_RE.match(name):
        return None, "Name: 1-48 letters, digits, space . _ - @ ( )"
    if not valid_host(ip):
        return None, "IP / hostname is not valid"
    if typ not in ("icmp", "tcp"):
        return None, "Check type must be icmp or tcp"
    if typ == "tcp" and not valid_port(port):
        return None, "TCP checks need a port (1-65535)"
    raw = d.get("vias")
    if raw is None:
        raw = [d.get("via")] if d.get("via") else [""]
    vias = []
    for v in raw if isinstance(raw, list) else [raw]:
        v = str(v or "").strip()
        if v not in vias:
            vias.append(v)
    if typ == "tcp" or not vias:
        vias = [""]
    target_panel = str((existing or {}).get("panel") or panel_for_new_object(d.get("panel")))
    global_master = (current_panel() == "*")
    if global_master:
        # Only Master's global ("All panels") view may compare a host across different panels,
        # and may clean up stale/renamed router names left by older configs.
        canon = lambda s: re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")
        by_canon = {canon(n): n for n in STATE["routers"]}
        cleaned = []
        for v in vias:
            if not v:
                if "" not in cleaned:
                    cleaned.append("")
                continue
            actual = v if v in STATE["routers"] else by_canon.get(canon(v))
            if actual and actual not in cleaned:
                cleaned.append(actual)
        vias = cleaned or [""]
    else:
        # A panel-bound admin (or Master acting inside one panel) can use only its own routers.
        for v in vias:
            if v:
                rv = STATE["routers"].get(v)
                if not rv or rv.get("panel", store.DEFAULT_PANEL_ID) != target_panel or not router_visible(v):
                    return None, f"Router '{v}' does not exist in this panel"
    key = sorted(vias)
    for h in STATE["hosts"]:
        if existing and h["id"] == existing["id"]:
            continue
        if h["ip"] == ip and h["type"] == typ and (h.get("port") or 0) == (port if typ == "tcp" else 0) \
                and sorted(engine.host_sources(h)) == key:
            return None, f"'{h['name']}' already monitors this target"
    return {"name": name, "ip": ip, "type": typ, "port": port if typ == "tcp" else None, "vias": vias}, None


@app.route("/api/hosts")
@login_required
def api_hosts():
    cp = current_panel()
    return jsonify([h for h in engine.hosts_view() if cp == "*" or h.get("panel") == cp])


@app.route("/api/hosts/add", methods=["POST"])
@action_required("manage_hosts")
def api_hosts_add():
    h, err = _host_from(body())
    if err:
        return jsonify({"error": err}), 400
    h.update(id=uuid.uuid4().hex[:10], enabled=True, panel=panel_for_new_object(body().get("panel")))
    STATE["hosts"].append(h)
    store.save_config()
    log_audit("host_add", f"{h['name']} {h['ip']}")
    engine.check_host_now(h["id"])
    return jsonify({"status": "ok", "id": h["id"]})


@app.route("/api/hosts/<hid>", methods=["PUT"])
@action_required("manage_hosts")
def api_hosts_edit(hid):
    cur = next((x for x in STATE["hosts"] if x["id"] == hid), None)
    if not cur or not panel_ok(cur.get("panel")):
        return jsonify({"error": "Host not found"}), 404
    d = body()
    if set(d) <= {"enabled"}:
        cur["enabled"] = to_bool(d.get("enabled", True))
    else:
        h, err = _host_from({**cur, **d}, cur)
        if err:
            return jsonify({"error": err}), 400
        cur.update(h)
        engine.host_state.pop(hid, None)
        engine.forget(f"host:{hid}")
    store.save_config()
    engine.check_host_now(hid)
    return jsonify({"status": "ok"})


@app.route("/api/hosts/remove", methods=["POST"])
@action_required("manage_hosts")
def api_hosts_remove():
    d = body()
    hid = d.get("id")
    cp = current_panel()
    def keep(h):
        if cp != "*" and h.get("panel") != cp:
            return True
        return h["id"] != hid if hid else h["ip"] != d.get("ip")
    before = len(STATE["hosts"])
    STATE["hosts"] = [h for h in STATE["hosts"] if keep(h)]
    if len(STATE["hosts"]) == before:
        return jsonify({"error": "Host not found"}), 404
    store.save_config()
    log_audit("host_remove", hid or d.get("ip"))
    return jsonify({"status": "ok"})


@app.route("/api/hosts/ping", methods=["POST"])
@action_required("operate")
def api_hosts_ping():
    engine.run_async(engine.poll_hosts)
    return jsonify({"status": "started"})


@app.route("/api/hosts/<hid>/history")
@login_required
def api_host_history(hid):
    hours = max(1, min(336, to_int(request.args.get("hours"), 24)))
    since = int(time.time()) - hours * 3600
    host = next((x for x in STATE["hosts"] if x["id"] == hid), None)
    if not host or not panel_ok(host.get("panel")):
        return jsonify({"error": "Host not found"}), 404
    cp = current_panel()
    with store.db() as c:
        if cp == "*":
            rows = c.execute("SELECT ts, latency, COALESCE(src,'') AS src FROM host_history WHERE host_id=? AND ts>=? ORDER BY ts",
                             (hid, since)).fetchall()
        else:
            rows = c.execute("SELECT ts, latency, COALESCE(src,'') AS src FROM host_history "
                             "WHERE host_id=? AND ts>=? AND (panel=? OR panel='' OR panel IS NULL) ORDER BY ts",
                             (hid, since, cp)).fetchall()
    order = engine.host_sources(host) if host else []
    by = {}
    for r in rows:
        by.setdefault(r["src"], []).append(r)
    for k in by:
        if k not in order:
            order.append(k)
    series = []
    for src in order:
        rs = by.get(src, [])
        vals = [r for r in rs if r["latency"] is not None]
        ms = [r["latency"] for r in vals]
        worst = max(vals, key=lambda r: r["latency"]) if vals else None
        avg = sum(ms) / len(ms) if ms else None
        # "high" = clearly above this source's own normal (2x average and +20 ms), shown as time ranges
        high = [r["ts"] for r in vals if avg and r["latency"] > max(avg * 2, avg + 20)]
        series.append({"src": src, "label": src or "This server",
                       "points": [{"t": r["ts"], "ms": r["latency"]} for r in rs[-1500:]],
                       "samples": len(rs), "uptime_pct": round(100 * len(vals) / len(rs), 2) if rs else None,
                       "avg": round(avg, 1) if avg is not None else None,
                       "min": min(ms) if ms else None, "max": max(ms) if ms else None,
                       "worst_at": worst["ts"] if worst else None, "high_count": len(high),
                       "high_last": max(high) if high else None})
    first = series[0] if series else {"points": [], "uptime_pct": None}
    return jsonify({"series": series, "points": first["points"], "uptime_pct": first["uptime_pct"]})


# ---------------------------------------------------------------------- telegram
@app.route("/api/telegram", methods=["GET", "POST"])
@role_required("admin")
def api_telegram():
    cp = current_panel()
    tg = store.get_panel(cp)["telegram"] if cp and cp != "*" else STATE["telegram"]
    if request.method == "GET":
        out = {k: v for k, v in tg.items() if k != "token"}
        out["token"] = "***" if tg.get("token") else ""
        out["token_hint"] = "…" + tg["token"][-4:] if tg.get("token") else ""
        out["status"] = ALERTS.stats
        return jsonify(out)
    d = body()
    if "proxy" in d and not valid_proxy(d["proxy"]):
        return jsonify({"error": "Proxy must start with http://, https://, socks5:// or socks5h://"}), 400
    tok = str(d.get("token", "")).strip()
    if tok and tok != "***":
        if not re.match(r"^\d+:[\w-]{20,}$", tok):
            return jsonify({"error": "That does not look like a bot token (123456:ABC…)"}), 400
        tg["token"] = tok
    if "chat_id" in d:
        tg["chat_id"] = str(d["chat_id"]).strip()
    if "chat_id_network" in d:
        tg["chat_id_network"] = str(d["chat_id_network"]).strip()
    if "proxy" in d:
        tg["proxy"] = str(d["proxy"]).strip()
    for k in ("enabled", "notify_pppoe", "notify_iface", "notify_olt", "notify_hosts", "notify_router", "notify_attack", "notify_health"):
        if k in d:
            tg[k] = to_bool(d[k])
    if tg["enabled"] and not (tg["token"] and tg["chat_id"]):
        tg["enabled"] = False
        store.save_config()
        return jsonify({"error": "Telegram needs both a bot token and a chat ID before it can be enabled"}), 400
    store.save_config()
    log_audit("telegram_save")
    return jsonify({"status": "ok"})


@app.route("/api/telegram/apply_all", methods=["POST"])
@role_required("master")
def api_telegram_apply_all():
    """Master-only: apply the current (global) bot/chat/category settings to every panel."""
    if current_panel() != "*":
        return jsonify({"error": "Select 'All panels (master)' before applying to all panels"}), 400
    d = body()
    if "proxy" in d and not valid_proxy(d["proxy"]):
        return jsonify({"error": "Proxy must start with http://, https://, socks5:// or socks5h://"}), 400

    def apply(tg):
        tok = str(d.get("token", "")).strip()
        if tok and tok != "***":
            if not re.match(r"^\d+:[\w-]{20,}$", tok):
                return "That does not look like a bot token (123456:ABC…)"
            tg["token"] = tok
        if "chat_id" in d:
            tg["chat_id"] = str(d["chat_id"]).strip()
        if "chat_id_network" in d:
            tg["chat_id_network"] = str(d["chat_id_network"]).strip()
        if "proxy" in d:
            tg["proxy"] = str(d["proxy"]).strip()
        for k in ("enabled", "notify_pppoe", "notify_iface", "notify_olt", "notify_hosts",
                  "notify_router", "notify_attack", "notify_health"):
            if k in d:
                tg[k] = to_bool(d[k])
        return ""

    err = apply(STATE["telegram"])
    if err:
        return jsonify({"error": err}), 400
    for pid in STATE.get("panels", {}):
        store.get_panel(pid)["telegram"] = copy.deepcopy(STATE["telegram"])
    disabled = []
    for pid in STATE.get("panels", {}):
        tg = store.get_panel(pid)["telegram"]
        if tg.get("enabled") and not (tg.get("token") and tg.get("chat_id")):
            tg["enabled"] = False
            disabled.append(pid)
    store.save_config()
    log_audit("telegram_apply_all")
    out = {"status": "ok", "panels": len(STATE.get("panels", {}))}
    if disabled:
        out["warning"] = "Enabled turned off for panels without a Chat ID: " + ", ".join(disabled)
    return jsonify(out)


def _tg_inputs():
    cp = current_panel()
    d, tg = body(), (store.get_panel(cp)["telegram"] if cp and cp != "*" else STATE["telegram"])
    token = str(d.get("token") or "").strip()
    token = tg["token"] if token in ("", "***") else token
    proxy = d["proxy"] if "proxy" in d else tg.get("proxy", "")
    key = "chat_id_network" if d.get("group") == "network" else "chat_id"
    return token, str(d.get(key) or tg.get(key, "")).strip(), str(proxy or "").strip()


@app.route("/api/telegram/test", methods=["POST"])
@role_required("admin")
def api_telegram_test():
    token, chat, proxy = _tg_inputs()
    if not valid_proxy(proxy):
        return jsonify({"error": "Invalid proxy URL"}), 400
    label = " (network group)" if body().get("group") == "network" else " (customer group)"
    res = ALERTS.send_test(token, chat, proxy, label)
    return jsonify(res), (400 if "error" in res else 200)


@app.route("/api/telegram/detect_chat", methods=["POST"])
@role_required("admin")
def api_telegram_detect():
    token, _, proxy = _tg_inputs()
    if not valid_proxy(proxy):
        return jsonify({"error": "Invalid proxy URL"}), 400
    res = ALERTS.detect_chats(token, proxy)
    if "error" in res:
        cp = current_panel()
        tg = store.get_panel(cp)["telegram"] if cp and cp != "*" else STATE["telegram"]
        saved = str(tg.get("chat_id") or "").strip()
        if saved:
            res["hint"] += f" Your saved Chat ID {saved} is active - Send test to confirm delivery."
    return jsonify(res), (400 if "error" in res else 200)


# ---------------------------------------------------------------- settings / users
@app.route("/api/settings", methods=["GET", "POST"])
@role_required("admin")
def api_settings():
    cp = current_panel()
    s = store.get_panel(cp)["settings"] if cp and cp != "*" else STATE["settings"]
    if request.method == "GET":
        return jsonify(s)
    d = body()
    if "timezone" in d:
        from zoneinfo import ZoneInfo
        tz = str(d["timezone"])
        try:
            ZoneInfo(tz)
        except Exception:
            # Portable Windows builds may ship without tzdata; allow UTC and fixed offsets.
            if tz not in ("UTC", "Etc/UTC") and not re.fullmatch(r"UTC[+-]\d{1,2}(:?\d{2})?", tz):
                return jsonify({"error": "Unknown timezone (example: Asia/Dhaka)"}), 400
        s["timezone"] = str(d["timezone"])
    limits = {"poll": {"pppoe": (15, 3600), "iface": (10, 3600), "hosts": (10, 3600), "olt": (30, 3600)},
              "alerts": {"confirm_cycles": (1, 10), "mass_drop": (2, 500)},
              "topsites": {"interval": (60, 3600)},
              "guard": {"interval": (15, 3600), "syn_per_src": (10, 100000), "udp_per_src": (10, 100000),
                        "icmp_per_src": (10, 100000), "conn_per_src": (50, 1000000), "victim_sources": (20, 100000),
                        "conntrack_pct": (50, 99), "cpu_pct": (50, 100), "mem_pct": (50, 100), "disk_pct": (50, 100),
                        "temp_c": (40, 120), "cooldown": (60, 86400)},
              "retention": {"history_days": (1, 365), "hosts_days": (1, 365), "events_days": (7, 730)}}
    for grp, keys in limits.items():
        for k, (lo, hi) in keys.items():
            if isinstance(d.get(grp), dict) and k in d[grp]:
                v = to_int(d[grp][k], -1)
                if not lo <= v <= hi:
                    return jsonify({"error": f"{grp}.{k} must be between {lo} and {hi}"}), 400
                s[grp][k] = v
    if isinstance(d.get("topsites"), dict) and "enabled" in d["topsites"]:
        s["topsites"]["enabled"] = to_bool(d["topsites"]["enabled"])
    if isinstance(d.get("guard"), dict) and "enabled" in d["guard"]:
        s["guard"]["enabled"] = to_bool(d["guard"]["enabled"])
    store.save_config()
    log_audit("settings_save")
    return jsonify({"status": "ok"})


@app.route("/api/branding", methods=["GET", "POST"])
@role_required("admin")
def api_branding():
    """Read/update the name and logo shown on every page, including login."""
    cp = current_panel()
    settings = store.get_panel(cp)["settings"] if cp and cp != "*" else STATE["settings"]
    b = settings.setdefault("brand", copy.deepcopy(store.DEFAULT_SETTINGS["brand"]))
    if request.method == "GET":
        return jsonify(brand_state())
    d = body()
    if "name" in d:
        name = str(d.get("name") or "").strip()
        if not BRAND_NAME_RE.match(name):
            return jsonify({"error": "Name must be 2-60 letters, digits, spaces or . & ( ) ' -"}), 400
        b["name"] = name
    if "logo" in d:
        raw = d.get("logo")
        if raw in (None, ""):
            b["logo"] = ""
        else:
            checked = valid_brand_logo(raw)
            if not checked:
                return jsonify({"error": "Logo must be a PNG, JPG, GIF or WebP image under 500 KB"}), 400
            b["logo"] = checked
    if cp and cp != "*":
        # Only the global/login brand follows a master (or a legacy single-panel admin).
        if cp == store.DEFAULT_PANEL_ID and not has_master_user():
            STATE["settings"]["brand"] = copy.deepcopy(b)
    else:
        # Master's global branding applies to every panel and the login page.
        STATE["settings"]["brand"] = copy.deepcopy(b)
        for p in STATE.get("panels", {}).values():
            p.setdefault("settings", {})["brand"] = copy.deepcopy(b)
    store.save_config()
    log_audit("branding_save")
    return jsonify({"status": "ok", **brand_state()})


def _admin_count(users):
    return sum(1 for u in users.values() if u.get("role") in ("admin", "master"))


def _clean_user_routers(raw, role, panel=None):
    """Router allowlist for a user. [] = every router in scope. Master is always global."""
    if role == "master" or not raw:
        return [], None
    if not isinstance(raw, list):
        return None, "Routers must be a list"
    names = []
    for n in raw:
        rn = str(n)
        r = STATE["routers"].get(rn)
        if not r:
            return None, f"Unknown router: {n}"
        if panel and panel != "*" and r.get("panel") != panel:
            return None, f"Router not in this panel: {n}"
        if rn not in names:
            names.append(rn)
    return names, None


def _clean_perms(raw, role):
    base = copy.deepcopy(store.DEFAULT_PERMS.get(role, store.DEFAULT_PERMS["viewer"]))
    if role == "master":
        return {"panels": list(store.PANELS), "actions": list(store.ACTIONS)}, None
    if not isinstance(raw, dict):
        return base, None
    panels = raw.get("panels", base["panels"])
    actions = raw.get("actions", base["actions"])
    if not isinstance(panels, list) or not isinstance(actions, list):
        return None, "Permissions format is invalid"
    panels = [x for x in panels if x in store.PANELS]
    actions = [x for x in actions if x in store.ACTIONS]
    if role == "admin":
        # admins keep normal admin panels; 'master' panel is explicit
        wanted_master = "master" in panels
        for p in store.PANELS:
            if p == "master":
                continue
            if p not in panels:
                panels.append(p)
        if wanted_master:
            if "master" not in panels:
                panels.append("master")
        else:
            panels = [p for p in panels if p != "master"]
    if "dashboard" not in panels:
        panels.insert(0, "dashboard")
    return {"panels": panels, "actions": actions}, None


@app.route("/api/users", methods=["GET", "POST"])
@role_required("admin")
def api_users():
    cp = current_panel()
    master = current_role() == "master"
    if request.method == "GET":
        rows = []
        for n, u in STATE["users"].items():
            if u.get("role") == "master" and not master:
                continue
            if not master and u.get("panel") != cp:
                continue
            rows.append({"username": n, "role": u.get("role", "viewer"), "created": u.get("created"),
                         "panel": u.get("panel", store.DEFAULT_PANEL_ID),
                         "routers": u.get("routers", []), "perms": role_perms(u.get("role"), u)})
        return jsonify(rows)
    d = body()
    name, pw, role = str(d.get("username", "")).strip(), str(d.get("password", "")), d.get("role", "viewer")
    if not USER_RE.match(name):
        return jsonify({"error": "Username: 3-32 letters, digits, . _ -"}), 400
    if name in STATE["users"]:
        return jsonify({"error": "That username already exists"}), 409
    if role not in ROLE_RANK:
        return jsonify({"error": "Unknown role"}), 400
    if role == "master" and not master:
        return jsonify({"error": "Only a master user can create a master account"}), 403
    if len(pw) < 8 or pw in WEAK_PASSWORDS:
        return jsonify({"error": "Password must be at least 8 characters and not a common one"}), 400
    # panel assignment: master accounts span all panels; every other account belongs to exactly one panel
    base = cp if cp and cp != "*" else store.DEFAULT_PANEL_ID
    if role == "master":
        panel = "*"
    elif not master:
        panel = cp  # admin can only create users inside own panel
    else:
        panel = str(d.get("panel") or base)
        if panel == "*":
            panel = base
    if panel != "*" and panel not in STATE.get("panels", {}):
        return jsonify({"error": "Unknown panel"}), 400
    routers, err = _clean_user_routers(d.get("routers"), role, panel)
    if err:
        return jsonify({"error": err}), 400
    perms, perr = _clean_perms(d.get("perms"), role)
    if perr:
        return jsonify({"error": perr}), 400
    if not master:
        if "master" in (perms or {}).get("panels", []):
            return jsonify({"error": "Only a master user can grant Master panel access"}), 403
        if "assign_master" in (perms or {}).get("actions", []):
            return jsonify({"error": "Only a master user can grant this permission"}), 403
    STATE["users"][name] = {"password_hash": generate_password_hash(pw), "role": role, "created": int(time.time()),
                            "routers": routers, "perms": perms, "panel": panel}
    store.save_config()
    log_audit("user_create", f"{name} ({role}) panel={panel} routers={','.join(routers) or 'all'}")
    return jsonify({"status": "ok"})


@app.route("/api/users/<name>", methods=["PUT", "DELETE"])
@role_required("admin")
def api_user_edit(name):
    u = STATE["users"].get(name)
    if not u:
        return jsonify({"error": "User not found"}), 404
    # Master accounts are invisible and untouchable to non-master users.
    if u.get("role") == "master" and current_role() != "master":
        return jsonify({"error": "User not found"}), 404
    # Panel isolation: non-master can manage only users in own panel.
    if current_role() != "master" and u.get("panel") != current_panel():
        return jsonify({"error": "User not found"}), 404
    if request.method == "DELETE":
        if name == session.get("user"):
            return jsonify({"error": "You cannot delete your own account"}), 400
        if u.get("role") in ("admin", "master") and _admin_count(STATE["users"]) <= 1:
            return jsonify({"error": "At least one admin must remain"}), 400
        if u.get("role") == "master" and sum(1 for x in STATE["users"].values() if x.get("role") == "master") <= 1:
            return jsonify({"error": "At least one master account must remain"}), 400
        if u.get("role") == "master" and current_role() != "master":
            return jsonify({"error": "Only a master user can delete a master account"}), 403
        STATE["users"].pop(name)
        store.save_config()
        log_audit("user_delete", name)
        return jsonify({"status": "ok"})
    d = body()
    if "role" in d:
        if d["role"] not in ROLE_RANK:
            return jsonify({"error": "Unknown role"}), 400
        if d["role"] == "master" and current_role() != "master":
            return jsonify({"error": "Only a master user can assign the master role"}), 403
        if u.get("role") in ("admin","master") and d["role"] not in ("admin","master") and _admin_count(STATE["users"]) <= 1:
            return jsonify({"error": "At least one admin must remain"}), 400
        if u.get("role") == "master" and d["role"] != "master" and sum(1 for x in STATE["users"].values() if x.get("role") == "master") <= 1:
            return jsonify({"error": "At least one master account must remain"}), 400
        u["role"] = d["role"]
    # demoting a master account must give it a real panel
    if u.get("role") == "master" and "role" in d and d["role"] != "master" and u.get("panel") == "*":
        cp = current_panel()
        u["panel"] = cp if cp and cp != "*" else store.DEFAULT_PANEL_ID
    # panel change: master only
    if "panel" in d:
        if current_role() != "master":
            return jsonify({"error": "Only master can change panel"}), 403
        np = "*" if u.get("role") == "master" else str(d.get("panel") or "")
        if np == "*" and u.get("role") != "master":
            return jsonify({"error": "Choose a specific panel for non-master users"}), 400
        if np != "*" and np not in STATE.get("panels", {}):
            return jsonify({"error": "Unknown panel"}), 400
        u["panel"] = np
    panel = u.get("panel", current_panel())
    if "routers" in d or "role" in d or "panel" in d:
        routers, err = _clean_user_routers(d.get("routers", u.get("routers", [])), u["role"], panel)
        if err:
            return jsonify({"error": err}), 400
        u["routers"] = routers
    if "perms" in d or "role" in d:
        perms, perr = _clean_perms(d.get("perms", u.get("perms", {})), u["role"])
        if perr:
            return jsonify({"error": perr}), 400
        if current_role() != "master":
            if "master" in (perms or {}).get("panels", []) and "master" not in ((u.get("perms") or {}).get("panels") or []):
                return jsonify({"error": "Only a master user can grant Master panel access"}), 403
            if "assign_master" in (perms or {}).get("actions", []):
                return jsonify({"error": "Only a master user can grant this permission"}), 403
        u["perms"] = perms
    if d.get("password"):
        if len(d["password"]) < 8 or d["password"] in WEAK_PASSWORDS:
            return jsonify({"error": "Password must be at least 8 characters and not a common one"}), 400
        u["password_hash"] = generate_password_hash(d["password"])
    store.save_config()
    log_audit("user_update", name)
    return jsonify({"status": "ok"})


@app.route("/api/change_password", methods=["POST"])
@login_required
def api_change_password():
    d = body()
    old, new = d.get("old_password", ""), d.get("new_password", "")
    if not old or not new:
        return jsonify({"error": "Fill in both password fields"}), 400
    if len(new) < 8:
        return jsonify({"error": "New password must be at least 8 characters"}), 400
    if new in WEAK_PASSWORDS:
        return jsonify({"error": "That password is too common - choose another"}), 400
    _, u = current_user()
    if not check_password_hash(u["password_hash"], old):
        return jsonify({"error": "Current password is wrong"}), 400
    if new == old:
        return jsonify({"error": "New password must differ from the current one"}), 400
    u["password_hash"] = generate_password_hash(new)
    store.save_config()
    session["must_change"] = False
    log_audit("password_change")
    return jsonify({"status": "ok"})


@app.route("/api/audit")
@role_required("admin")
def api_audit():
    limit = max(1, min(500, to_int(request.args.get("limit"), 100)))
    cp = current_panel()
    with store.db() as c:
        if cp == "*":
            rows = [dict(r) for r in c.execute("SELECT ts,user,ip,action,detail,COALESCE(panel,'') panel FROM audit_log ORDER BY id DESC LIMIT ?",
                                               (limit,))]
        else:
            rows = [dict(r) for r in c.execute(
                "SELECT ts,user,ip,action,detail,COALESCE(panel,'') panel FROM audit_log WHERE panel=? OR ((panel='' OR panel IS NULL) AND ?=?) ORDER BY id DESC LIMIT ?",
                (cp, cp, store.DEFAULT_PANEL_ID, limit))]
    return jsonify(rows)


@app.route("/api/config/export")
@role_required("admin")
def api_config_export():
    if current_role() != "master":
        return deny(403, "Only master can export the full configuration")
    log_audit("config_export")
    with store.CONFIG_LOCK, open(store.CONFIG_FILE, encoding="utf-8") as f:
        data = json.load(f)
    data.pop("secret_key", None)
    fn = time.strftime("ispmon-config-%Y%m%d-%H%M.json")
    return Response(json.dumps(data, indent=2, ensure_ascii=False), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename={fn}"})


@app.route("/api/config/import", methods=["POST"])
@role_required("admin")
def api_config_import():
    if current_role() != "master":
        return deny(403, "Only master can import the full configuration")
    d = body()
    if not any(k in d for k in ("routers", "olts", "hosts", "users", "telegram", "settings", "onus", "backup", "acs")):
        return jsonify({"error": "This is not an ISP Monitor config file"}), 400
    with store.CONFIG_LOCK:
        try:
            import shutil
            shutil.copy2(store.CONFIG_FILE, store.CONFIG_FILE + f".bak-{int(time.time())}")
        except OSError:
            pass
        d["secret_key"] = STATE["secret_key"]
        if "users" not in d:
            d["users"] = STATE["users"]
        with open(store.CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f)
        store.load_config()
    log_audit("config_import")
    engine.run_async(engine.poll_pppoe)
    return jsonify({"status": "ok"})


# ----------------------------------------------------------------------- backups
@app.route("/backups")
@role_required("admin")
def page_backup():
    return page("backups.html")


@app.route("/api/backups")
@role_required("admin")
def api_backup():
    cp = current_panel()
    p = cp if cp and cp != "*" else store.DEFAULT_PANEL_ID
    routers = [n for n, r in STATE["routers"].items() if cp == "*" or r.get("panel") == cp]
    job = backup_mod.JOB
    if cp != "*" and job.get("panel") not in (cp, "", None):
        job = {"running": False, "results": [], "panel": cp}
    return jsonify({"settings": backup_mod.public_settings(cp), "files": backup_mod.list_backups(panel=cp),
                    "log": backup_mod.recent_log(60, cp), "routers": routers,
                    "job": job, "dir": backup_mod._root(p)})


@app.route("/api/backups/settings", methods=["POST"])
@role_required("admin")
def api_backup_settings():
    cp = current_panel()
    new, err = backup_mod.clean_settings(body(), cp)
    if err:
        return jsonify({"error": err}), 400
    if cp and cp != "*":
        store.get_panel(cp)["backup"] = new
    else:
        STATE["backup"] = new
    store.save_config()
    log_audit("backup_settings", f"enabled={new['enabled']} {new['time']}")
    return jsonify({"status": "ok"})


@app.route("/api/backups/run", methods=["POST"])
@role_required("admin")
def api_backup_run():
    cp = current_panel()
    d = body()
    pool = {n: r for n, r in STATE["routers"].items() if cp == "*" or r.get("panel") == cp}
    wanted = d.get("routers") or []
    names = [str(n) for n in wanted if str(n) in pool] or ([] if wanted else list(pool))
    kinds = [k for k in ("rsc", "backup") if k in (d.get("kinds") or [])]
    if not names:
        return jsonify({"error": "Add a router first"}), 400
    if not kinds:
        return jsonify({"error": "Choose .rsc, .backup or both"}), 400
    if not backup_mod.start_async(names, kinds, "manual", cp):
        return jsonify({"error": "A backup is already running"}), 409
    log_audit("backup_run", ",".join(names))
    return jsonify({"status": "started"})


@app.route("/api/backups/job")
@role_required("admin")
def api_backup_job():
    cp = current_panel()
    job = backup_mod.JOB
    if cp != "*" and job.get("panel") not in (cp, "", None):
        return jsonify({"running": False, "results": [], "panel": cp})
    return jsonify(job)


@app.route("/api/backups/file/<router>/<date>/<name>")
@role_required("admin")
def api_backup_file(router, date, name):
    cp = current_panel()
    if cp != "*" and (STATE["routers"].get(router) or {}).get("panel") != cp:
        return jsonify({"error": "File not found"}), 404
    p = backup_mod.file_path(router, date, name, cp)
    if not p:
        return jsonify({"error": "File not found"}), 404
    log_audit("backup_download", f"{router}/{date}/{name}")
    return send_file(p, as_attachment=True, download_name=name)


@app.route("/api/backups/file", methods=["DELETE"])
@role_required("admin")
def api_backup_delete():
    cp = current_panel()
    d = body()
    if cp != "*" and (STATE["routers"].get(str(d.get("router", ""))) or {}).get("panel") != cp:
        return jsonify({"error": "File not found"}), 404
    if not backup_mod.delete_file(str(d.get("router", "")), str(d.get("date", "")), str(d.get("name", "")), cp):
        return jsonify({"error": "File not found"}), 404
    log_audit("backup_delete", f"{d.get('router')}/{d.get('date')}/{d.get('name')}")
    return jsonify({"status": "ok"})


@app.route("/api/backups/test_dest", methods=["POST"])
@role_required("admin")
def api_backup_test_dest():
    cp = current_panel()
    d = body()
    kind = str(d.get("kind", ""))
    new, err = backup_mod.clean_settings(d.get("settings") or {}, cp)   # test what is on screen, without saving
    if err:
        return jsonify({"error": err}), 400
    if cp and cp != "*":
        panel_obj = store.get_panel(cp)
        old = panel_obj["backup"]
        panel_obj["backup"] = new
    else:
        old = STATE["backup"]
        STATE["backup"] = new
    try:
        backup_mod.test_destination(kind, cp)
        return jsonify({"status": "ok"})
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": (str(e) or e.__class__.__name__)[:300]}), 502
    finally:
        if cp and cp != "*":
            panel_obj["backup"] = old
        else:
            STATE["backup"] = old


@app.route("/api/backups/test_ssh", methods=["POST"])
@role_required("admin")
def api_backup_test_ssh():
    name = str(body().get("name", ""))
    info = STATE["routers"].get(name)
    if not info or not router_ok(name):
        return jsonify({"error": "Router not found"}), 404
    try:
        with backup_mod.RouterSSH(info, timeout=15) as ssh:
            if ssh.new_hostkey:
                info["ssh_hostkey"] = ssh.new_hostkey
                store.save_config()
            out, _ = ssh.run(":put [/system identity get name]", 20)
        return jsonify({"status": "ok", "identity": out.strip()})
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": (str(e) or e.__class__.__name__)[:300],
                        "hint": "Enable /ip service ssh and give the user ssh, ftp, read, write, policy, test, sensitive."}), 502


# ------------------------------------------------------------ customer routers (GenieACS / TR-069)
def _acs_call(fn, *a):
    cp = current_panel()
    acs_mod.scope_panel(cp if cp and cp != "*" else "")
    try:
        return fn(*a), None
    except acs_mod.AcsError as e:
        return None, (jsonify({"error": str(e)}), 502)
    finally:
        acs_mod.scope_panel("")


@app.route("/customer-routers")
@role_required("operator")
def page_acs():
    return page("acs.html")


@app.route("/api/acs/settings", methods=["GET", "POST"])
@role_required("admin")
def api_acs_settings():
    cp = current_panel()
    c = store.get_panel(cp)["acs"] if cp and cp != "*" else STATE["acs"]
    if request.method == "GET":
        return jsonify({"url": c["url"], "user": c["user"], "has_password": bool(c["password"])})
    d = body()
    url = str(d.get("url", "")).strip().rstrip("/")
    if url and not re.match(r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[\w./-]*)?$", url):
        return jsonify({"error": "URL must look like http://10.100.200.200:7557"}), 400
    c["url"], c["user"] = url, str(d.get("user", "")).strip()[:64]
    if d.get("password"):
        c["password"] = str(d["password"])[:128]
    store.save_config()
    log_audit("acs_settings", url)
    return jsonify({"status": "ok"})


@app.route("/api/acs/devices")
@role_required("operator")
def api_acs_devices():
    rows, err = _acs_call(acs_mod.find_devices, request.args.get("q", ""))
    return err or jsonify({"rows": rows})


@app.route("/api/acs/device")
@role_required("operator")
def api_acs_device():
    info, err = _acs_call(acs_mod.get_device, request.args.get("id", ""))
    return err or jsonify(info)


@app.route("/api/acs/apply", methods=["POST"])
@role_required("operator")
def api_acs_apply():
    d = body()
    did = str(d.get("id", ""))
    info, err = _acs_call(acs_mod.get_device, did)      # paths always come from the device itself
    if err:
        return err
    pairs, what = [], []
    p = info["paths"]
    user, pw = str(d.get("ppp_user", "")).strip(), str(d.get("ppp_pass", ""))
    if user or pw:
        if not p["ppp_user"]:
            return jsonify({"error": "This device has no PPPoE settings that can be changed"}), 400
        if user:
            if not 1 <= len(user) <= 64 or any(ord(ch) < 32 for ch in user):
                return jsonify({"error": "PPPoE username must be 1-64 characters"}), 400
            pairs.append((p["ppp_user"], user)); what.append("pppoe user")
        if pw:
            if not 1 <= len(pw) <= 64:
                return jsonify({"error": "PPPoE password must be 1-64 characters"}), 400
            pairs.append((p["ppp_pass"], pw)); what.append("pppoe password")
    for w in d.get("wifi") or []:
        match = next((x for x in p["wifi"] if x["ssid"] == w.get("ssid")), None)
        if not match:
            return jsonify({"error": "Unknown WiFi network for this device"}), 400
        ssid, wpw = str(w.get("name", "")).strip(), str(w.get("pass", ""))
        if ssid:
            if len(ssid.encode()) > 32:
                return jsonify({"error": "WiFi name can be at most 32 characters"}), 400
            pairs.append((match["ssid"], ssid)); what.append("wifi name")
        if wpw:
            if not match["pass"]:
                return jsonify({"error": "This device does not allow changing the WiFi password here"}), 400
            if not 8 <= len(wpw) <= 63:
                return jsonify({"error": "WiFi password must be 8-63 characters"}), 400
            pairs.append((match["pass"], wpw)); what.append("wifi password")
    if not pairs:
        return jsonify({"error": "Nothing to change"}), 400
    res, err = _acs_call(acs_mod.set_params, did, pairs)
    if err:
        return err
    log_audit("acs_apply", f"{did}: {', '.join(what)} ({res})")
    return jsonify({"status": res})


@app.route("/api/acs/reboot", methods=["POST"])
@role_required("operator")
def api_acs_reboot():
    did = str(body().get("id", ""))
    res, err = _acs_call(acs_mod.reboot, did)
    if err:
        return err
    log_audit("acs_reboot", did)
    return jsonify({"status": res})


@app.route("/api/acs/factory_reset", methods=["POST"])
@role_required("admin")
def api_acs_factory_reset():
    did = str(body().get("id", ""))
    res, err = _acs_call(acs_mod.factory_reset, did)
    if err:
        return err
    log_audit("acs_factory_reset", did)
    return jsonify({"status": res})


# ----------------------------------------------------------------------- startup
_lock_handle = None


def acquire_instance_lock():
    """Only one monitor per install: two copies would poll twice, send duplicate Telegram
    alerts and show different data on every refresh."""
    global _lock_handle
    try:
        import fcntl
    except ImportError:          # Windows
        return True
    fh = open(os.path.join(os.path.dirname(store.CONFIG_FILE), "ispmon.lock"), "a+")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.seek(0)
        log.error("Another ISP Monitor instance is already running (pid %s). Stop it first.", fh.read().strip() or "?")
        return False
    fh.seek(0); fh.truncate(); fh.write(str(os.getpid())); fh.flush()
    _lock_handle = fh
    return True


if not to_bool(os.environ.get("ISPMON_NO_WORKERS")):
    if not acquire_instance_lock():
        sys.exit("ERROR: another ISP Monitor process is already running. Run: ps aux | grep app.py")
    engine.start_workers()


def main():
    host = os.environ.get("ISPMON_HOST", "0.0.0.0")
    port = to_int(os.environ.get("ISPMON_PORT"), 5000)
    print("=" * 60)
    print(f"  ISP Monitor Pro {__version__}")
    print(f"  Open: http://localhost:{port}")
    print("  First login: admin / admin123  (you must change it immediately)")
    print("=" * 60)
    try:
        from waitress import serve
        serve(app, host=host, port=port, threads=12, ident="ISP-Monitor")
    except ImportError:
        app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
