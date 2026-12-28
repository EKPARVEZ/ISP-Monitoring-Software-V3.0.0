"""MikroTik backups.

* .rsc    - text export (/export), read over SSH
* .backup - binary backup (/system backup save), copied with SFTP and removed from the router again
Files are kept on this server by date and can be sent to e-mail, Telegram, Google Drive and WebDAV
(Nextcloud, ownCloud, many NAS boxes). Needs the SSH service on the router and a user with the
ssh, ftp, read, write, policy, test and sensitive policies.
"""
import email.message
import json
import logging
import os
import re
import shutil
import smtplib
import ssl
import threading
import time
from datetime import timedelta

import requests

from . import store
from .alerts import _proxies, now_local, valid_proxy
from .util import to_int

log = logging.getLogger("ispmon.backup")

BACKUP_DIR = os.environ.get("ISPMON_BACKUP_DIR") or os.path.join(store.BASE_DIR, "backups")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
FILE_RE = re.compile(r"^[A-Za-z0-9._-]{1,140}\.(rsc|backup)$")
PASS_RE = re.compile(r"^[A-Za-z0-9_.@#%+=-]{1,64}$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
MAX_MAIL_BYTES = 24 * 1024 * 1024
SECRET_FIELDS = {"email": ("password",), "gdrive": ("client_secret", "refresh_token"), "webdav": ("password",)}

LOCK = threading.Lock()
JOB = {"running": False, "started": 0, "current": "", "results": [], "trigger": "", "panel": ""}


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(s)).strip("._") or "router"


# ------------------------------------------------------------------------ SSH
class RouterSSH:
    """SSH/SFTP to one router. The host key is pinned on first use; a changed key is refused."""

    def __init__(self, info, timeout=30):
        self.info, self.timeout, self.client, self.new_hostkey = info, timeout, None, ""

    def __enter__(self):
        import paramiko
        outer = self

        class Pin(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                fp = key.get_fingerprint().hex()
                known = outer.info.get("ssh_hostkey", "")
                if known and known != fp:
                    raise paramiko.SSHException("The router's SSH host key changed. If you replaced the router, "
                                                "edit it in Settings → Routers and clear the pinned key")
                outer.new_hostkey = "" if known else fp

        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(Pin())
        c.connect(self.info["ip"], port=to_int(self.info.get("ssh_port"), 22) or 22, username=self.info["user"],
                  password=self.info.get("pass", ""), timeout=self.timeout, banner_timeout=self.timeout,
                  auth_timeout=self.timeout, look_for_keys=False, allow_agent=False)
        self.client = c
        return self

    def __exit__(self, *a):
        try:
            self.client.close()
        except Exception:
            pass

    def run(self, cmd, timeout=120):
        _, out, err = self.client.exec_command(cmd, timeout=timeout)
        return out.read().decode("utf-8", "replace").replace("\r", ""), err.read().decode("utf-8", "replace")

    def exists(self, remote):
        sftp = self.client.open_sftp()
        try:
            sftp.stat(remote)
            return True
        except IOError:
            return False
        finally:
            sftp.close()

    def fetch(self, remote):
        sftp = self.client.open_sftp()
        try:
            with sftp.open(remote, "rb") as f:
                return f.read()
        finally:
            sftp.close()


BAD_EXPORT = ("syntax error", "expected end of command", "bad command", "no such command", "failure:")


def export_rsc(ssh, sensitive=True):
    """Full text export. RouterOS 7 hides passwords unless show-sensitive is given; v6 does not know that flag."""
    cmds = ["/export show-sensitive", "/export"] if sensitive else ["/export hide-sensitive", "/export"]
    last = ""
    for cmd in cmds:
        out, err = ssh.run(cmd)
        text = out.strip()
        if len(text) > 50 and not any(b in text[:300].lower() for b in BAD_EXPORT):
            return (text + "\n").encode("utf-8")
        last = (err or text or "empty answer").strip()[:200]
    raise RuntimeError(f"Export failed: {last}")


def make_backup(ssh, password=""):
    """Create a binary backup on the router, copy it here, delete it from the router."""
    name = f"ispmon-{int(time.time())}"
    cmd = f"/system backup save name={name}" + (f" password={password}" if password else " dont-encrypt=yes")
    remote = name + ".backup"
    try:
        out, err = ssh.run(cmd)
        if any(b in (out + err).lower() for b in BAD_EXPORT):
            raise RuntimeError(f"Backup command refused: {(out + err).strip()[:200]}")
        for _ in range(40):
            if ssh.exists(remote):
                break
            time.sleep(1)
        else:
            raise RuntimeError("The router did not create the backup file in 40 s")
        time.sleep(1)
        data = ssh.fetch(remote)
        if len(data) < 100:
            raise RuntimeError("Backup file is empty")
        return data
    finally:
        try:
            ssh.run(f"/file remove {remote}")
        except Exception:
            pass


# --------------------------------------------------------------------- storage
def _root(panel=""):
    """Default panel uses the legacy root folder; each other panel gets its own folder."""
    p = safe_name(panel or "")
    if p and p != store.DEFAULT_PANEL_ID:
        return os.path.join(BACKUP_DIR, p)
    return BACKUP_DIR


def _dir(router, date, panel=""):
    return os.path.join(_root(panel), safe_name(router), date)


def save_file(router, date, name, data, panel=""):
    d = _dir(router, date, panel)
    os.makedirs(d, mode=0o700, exist_ok=True)
    path = os.path.join(d, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


def list_backups(router=None, panel=""):
    out = []
    roots = [(panel or "", _root(panel))]
    if panel == "*":
        roots = [(store.DEFAULT_PANEL_ID, BACKUP_DIR)]
        if os.path.isdir(BACKUP_DIR):
            for pid in sorted(os.listdir(BACKUP_DIR)):
                p = os.path.join(BACKUP_DIR, pid)
                if os.path.isdir(p) and pid != safe_name(store.DEFAULT_PANEL_ID):
                    roots.append((pid, p))
    seen = set()
    for pid, root in roots:
        if root in seen or not os.path.isdir(root):
            continue
        seen.add(root)
        for rdir in sorted(os.listdir(root)):
            if router and rdir != safe_name(router):
                continue
            rp = os.path.join(root, rdir)
            if not os.path.isdir(rp):
                continue
            for date in os.listdir(rp):
                dp = os.path.join(rp, date)
                if not DATE_RE.match(date) or not os.path.isdir(dp):
                    continue
                for fn in os.listdir(dp):
                    if FILE_RE.match(fn):
                        st = os.stat(os.path.join(dp, fn))
                        out.append({"router": rdir, "date": date, "name": fn, "kind": fn.rsplit(".", 1)[1],
                                    "size": st.st_size, "mtime": int(st.st_mtime), "panel": pid})
    out.sort(key=lambda x: (x["date"], x["mtime"]), reverse=True)
    return out


def file_path(router, date, name, panel=""):
    """Absolute path of a stored backup, or None. Every part is validated: no path traversal."""
    if not DATE_RE.match(date or "") or not FILE_RE.match(name or "") or router != safe_name(router):
        return None
    p = os.path.join(_root(panel), router, date, name)
    return p if os.path.isfile(p) else None


def delete_file(router, date, name, panel=""):
    p = file_path(router, date, name, panel)
    if not p:
        return False
    os.remove(p)
    for d in (os.path.dirname(p), os.path.dirname(os.path.dirname(p))):
        try:
            os.rmdir(d)
        except OSError:
            break
    return True


def prune(days, panel=""):
    """Delete local backups older than `days` (cloud copies are never deleted)."""
    if days <= 0 or not os.path.isdir(BACKUP_DIR):
        return 0
    cutoff = (now_local() - timedelta(days=days)).strftime("%Y-%m-%d")
    n = 0
    for b in list_backups(panel=panel):
        if b["date"] < cutoff and delete_file(b["router"], b["date"], b["name"], b.get("panel")):
            n += 1
    return n


def _log(router, kind, status, size, name, detail, trigger, panel=""):
    try:
        with store.db() as c:
            c.execute("INSERT INTO backup_log(ts,router,kind,status,size,name,detail,trigger,panel) VALUES (?,?,?,?,?,?,?,?,?)",
                      (int(time.time()), router, kind, status, size, name, str(detail)[:500], trigger, str(panel or "")[:48]))
            c.execute("DELETE FROM backup_log WHERE ts < ?", (int(time.time()) - 180 * 86400,))
    except Exception:
        log.exception("backup log write failed")


def recent_log(limit=100, panel=""):
    try:
        with store.db() as c:
            if panel == "*":
                rows = c.execute("SELECT * FROM backup_log ORDER BY id DESC LIMIT ?", (limit,))
            elif panel == store.DEFAULT_PANEL_ID:
                rows = c.execute("SELECT * FROM backup_log WHERE panel=? OR panel='' OR panel IS NULL ORDER BY id DESC LIMIT ?",
                                 (panel, limit))
            else:
                rows = c.execute("SELECT * FROM backup_log WHERE panel=? ORDER BY id DESC LIMIT ?", (panel, limit))
            return [dict(r) for r in rows]
    except Exception:
        return []


# -------------------------------------------------------------------- delivery
def _tg_cfg(panel=""):
    return store.panel_telegram(panel or store.DEFAULT_PANEL_ID)


def send_email(cfg, subject, body, files):
    total = sum(os.path.getsize(p) for p, _ in files)
    if total > MAX_MAIL_BYTES:
        raise RuntimeError(f"Files are {total // 1048576} MB, more than most mail servers accept (24 MB)")
    msg = email.message.EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, cfg["from"] or cfg["user"], cfg["to"]
    msg.set_content(body)
    for p, name in files:
        with open(p, "rb") as f:
            msg.add_attachment(f.read(), maintype="application", subtype="octet-stream", filename=name)
    ctx = ssl.create_default_context()
    port = to_int(cfg["port"], 587)
    if cfg["security"] == "ssl":
        smtp = smtplib.SMTP_SSL(cfg["host"], port, timeout=60, context=ctx)
    else:
        smtp = smtplib.SMTP(cfg["host"], port, timeout=60)
    with smtp:
        if cfg["security"] == "starttls":
            smtp.starttls(context=ctx)
        if cfg["user"]:
            smtp.login(cfg["user"], cfg["password"])
        smtp.send_message(msg)


def send_telegram_files(caption, files, tg=None):
    tg = tg or _tg_cfg()
    if not tg.get("token") or not tg.get("chat_id"):
        raise RuntimeError("Telegram bot token / chat ID are not set (Settings → Telegram alerts)")
    for p, name in files:
        if os.path.getsize(p) > 49 * 1048576:
            raise RuntimeError(f"{name} is bigger than Telegram's 50 MB limit")
        with open(p, "rb") as f:
            r = requests.post(f"https://api.telegram.org/bot{tg['token']}/sendDocument",
                              data={"chat_id": tg["chat_id"], "caption": caption[:900]},
                              files={"document": (name, f)}, proxies=_proxies(tg.get("proxy")), timeout=180)
        try:
            ok = r.json().get("ok")
            desc = r.json().get("description", "")
        except ValueError:
            ok, desc = False, f"HTTP {r.status_code}"
        if not ok:
            raise RuntimeError(f"Telegram: {desc}")


def _g_token(cfg):
    r = requests.post("https://oauth2.googleapis.com/token", data={
        "client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
        "refresh_token": cfg["refresh_token"], "grant_type": "refresh_token"}, timeout=30)
    if r.status_code != 200:
        try:
            msg = r.json().get("error_description") or r.json().get("error")
        except ValueError:
            msg = f"HTTP {r.status_code}"
        raise RuntimeError(f"Google sign-in failed: {msg}")
    return r.json()["access_token"]


def _g_folder(tok, name, parent):
    h = {"Authorization": f"Bearer {tok}"}
    esc = name.replace("\\", "\\\\").replace("'", "\\'")
    q = f"name = '{esc}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false and '{parent or 'root'}' in parents"
    r = requests.get("https://www.googleapis.com/drive/v3/files", headers=h, params={"q": q, "fields": "files(id)", "pageSize": 1}, timeout=30)
    if r.status_code != 200:
        raise RuntimeError(f"Google Drive: {r.json().get('error', {}).get('message', r.status_code)}")
    files = r.json().get("files", [])
    if files:
        return files[0]["id"]
    meta = {"name": name, "mimeType": "application/vnd.google-apps.folder"}
    if parent:
        meta["parents"] = [parent]
    r = requests.post("https://www.googleapis.com/drive/v3/files", headers=h, json=meta, timeout=30)
    if r.status_code != 200:
        raise RuntimeError(f"Google Drive: {r.json().get('error', {}).get('message', r.status_code)}")
    return r.json()["id"]


def send_gdrive(cfg, router, date, files):
    tok = _g_token(cfg)
    parent = _g_folder(tok, cfg["folder"] or "MikroTik Backups", None)
    parent = _g_folder(tok, safe_name(router), parent)
    parent = _g_folder(tok, date, parent)
    for p, name in files:
        with open(p, "rb") as f:
            data = f.read()
        b = "ispmon-boundary-7f3a"
        body = (f"--{b}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n".encode()
                + json.dumps({"name": name, "parents": [parent]}).encode()
                + f"\r\n--{b}\r\nContent-Type: application/octet-stream\r\n\r\n".encode() + data + f"\r\n--{b}--".encode())
        r = requests.post("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart",
                          headers={"Authorization": f"Bearer {tok}", "Content-Type": f"multipart/related; boundary={b}"},
                          data=body, timeout=300)
        if r.status_code not in (200, 201):
            raise RuntimeError(f"Google Drive upload: {r.json().get('error', {}).get('message', r.status_code)}")


def send_webdav(cfg, router, date, files):
    base = cfg["url"].rstrip("/")
    auth = (cfg["user"], cfg["password"]) if cfg["user"] else None
    path = base
    for seg in (safe_name(router), date):
        path += "/" + seg
        r = requests.request("MKCOL", path, auth=auth, timeout=30)
        if r.status_code not in (200, 201, 301, 405):      # 405 = already exists
            raise RuntimeError(f"WebDAV could not create folder {seg}: HTTP {r.status_code}")
    for p, name in files:
        with open(p, "rb") as f:
            r = requests.put(f"{path}/{name}", data=f, auth=auth, timeout=300)
        if r.status_code not in (200, 201, 204):
            raise RuntimeError(f"WebDAV upload: HTTP {r.status_code}")


def deliver(router, date, files, panel=""):
    """Send the files of one router run to every enabled destination. -> [{dest, ok, error}]"""
    cfg = store.panel_backup(panel or store.DEFAULT_PANEL_ID)
    sub = f"MikroTik backup - {router} - {date}"
    body = f"Router: {router}\nDate: {date}\nFiles:\n" + "\n".join(f"  {n}" for _, n in files)
    jobs = []
    if cfg["email"]["enabled"]:
        jobs.append(("email", lambda: send_email(cfg["email"], sub, body, files)))
    if cfg["telegram"]["enabled"]:
        jobs.append(("telegram", lambda: send_telegram_files(sub, files, store.panel_telegram(panel))))
    if cfg["gdrive"]["enabled"]:
        jobs.append(("gdrive", lambda: send_gdrive(cfg["gdrive"], router, date, files)))
    if cfg["webdav"]["enabled"]:
        jobs.append(("webdav", lambda: send_webdav(cfg["webdav"], router, date, files)))
    out = []
    for name, fn in jobs:
        try:
            fn()
            out.append({"dest": name, "ok": True, "error": ""})
        except Exception as e:
            log.warning("backup delivery to %s failed: %s", name, e)
            out.append({"dest": name, "ok": False, "error": (str(e) or e.__class__.__name__)[:200]})
    return out


def test_destination(kind, panel=""):
    """Tiny test for one destination. Raises with a readable message when it does not work."""
    cfg = store.panel_backup(panel or store.DEFAULT_PANEL_ID)
    root = _root(panel)
    tmp = os.path.join(root, ".test.rsc")
    os.makedirs(root, mode=0o700, exist_ok=True)
    with open(tmp, "w") as f:
        f.write("# ISP Monitor backup test file\n")
    try:
        files = [(tmp, "ispmon-test.rsc")]
        if kind == "email":
            c = cfg["email"]
            if not (c["host"] and c["to"]):
                raise RuntimeError("Fill in the SMTP server and the receiver address first")
            send_email(c, "ISP Monitor backup test", "If you can read this, backup e-mail works.", files)
        elif kind == "telegram":
            send_telegram_files("ISP Monitor backup test", files, store.panel_telegram(panel))
        elif kind == "gdrive":
            c = cfg["gdrive"]
            if not (c["client_id"] and c["client_secret"] and c["refresh_token"]):
                raise RuntimeError("Client ID, client secret and refresh token are required")
            send_gdrive(c, "test", now_local().strftime("%Y-%m-%d"), files)
        elif kind == "webdav":
            c = cfg["webdav"]
            if not c["url"]:
                raise RuntimeError("Enter the WebDAV folder URL first")
            send_webdav(c, "test", now_local().strftime("%Y-%m-%d"), files)
        else:
            raise RuntimeError("Unknown destination")
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


# ------------------------------------------------------------------ one router
def run_router(name, kinds, trigger="manual", panel=None):
    """Back up one router. -> {"router","date","files":[{kind,name,size}],"errors":[...],"deliveries":[...]}"""
    info = store.STATE["routers"].get(name)
    if not info:
        return {"router": name, "date": "", "files": [], "errors": ["Router not found"], "deliveries": []}
    panel = str(panel or info.get("panel") or store.DEFAULT_PANEL_ID)
    cfg = store.panel_backup(panel)
    now = now_local()
    date, stamp = now.strftime("%Y-%m-%d"), now.strftime("%Y-%m-%d_%H%M")
    res = {"router": name, "date": date, "files": [], "errors": [], "deliveries": []}
    paths = []
    try:
        with RouterSSH(info) as ssh:
            if ssh.new_hostkey:
                info["ssh_hostkey"] = ssh.new_hostkey
                store.save_config()
            for kind in kinds:
                fname = f"{safe_name(name)}_{stamp}.{kind}"
                try:
                    data = export_rsc(ssh, cfg["sensitive"]) if kind == "rsc" else make_backup(ssh, cfg["backup_password"])
                    p = save_file(name, date, fname, data, panel)
                    paths.append((p, fname))
                    res["files"].append({"kind": kind, "name": fname, "size": len(data)})
                    _log(name, kind, "ok", len(data), fname, "", trigger, panel)
                except Exception as e:
                    msg = (str(e) or e.__class__.__name__)[:300]
                    res["errors"].append(f".{kind}: {msg}")
                    _log(name, kind, "failed", 0, fname, msg, trigger, panel)
    except Exception as e:
        msg = f"SSH: {(str(e) or e.__class__.__name__)[:300]}"
        res["errors"].append(msg)
        _log(name, "-", "failed", 0, "", msg, trigger, panel)
    if paths:
        res["deliveries"] = deliver(name, date, paths, panel)
        for d in res["deliveries"]:
            if not d["ok"]:
                _log(name, d["dest"], "failed", 0, "", f"delivery: {d['error']}", trigger, panel)
    return res


def run_many(routers, kinds, trigger="manual", notify=None, panel=""):
    """Sequential backup of several routers; progress is visible in JOB."""
    with LOCK:
        if JOB["running"]:
            return False
        JOB.update(running=True, started=time.time(), current="", results=[], trigger=trigger, panel=panel)
    try:
        for name in routers:
            JOB["current"] = name
            JOB["results"].append(run_router(name, kinds, trigger, panel))
        removed = prune(to_int(store.panel_backup(panel or store.DEFAULT_PANEL_ID)["retention_days"], 30), panel)
        if notify:
            notify(JOB["results"], removed, panel)
    finally:
        JOB.update(running=False, current="")
    return True


# ------------------------------------------------------------------- scheduler
def due(cfg, now):
    if not cfg["enabled"] or not cfg["kinds"]:
        return False
    hh, mm = (int(x) for x in cfg["time"].split(":"))
    sched = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if now < sched or now - sched > timedelta(hours=6):      # not yet / missed by more than 6 h
        return False
    return now.weekday() in cfg["days"] and cfg["last_run"] != now.strftime("%Y-%m-%d")


def targets(cfg, panel=None):
    pool = {n: r for n, r in store.STATE["routers"].items()
            if panel is None or panel == "*" or r.get("panel") == panel}
    names = [n for n in cfg["routers"] if n in pool] or list(pool)
    return names


# ---------------------------------------------------------------- settings API
def public_settings(panel=""):
    cfg = json.loads(json.dumps(store.panel_backup(panel or store.DEFAULT_PANEL_ID)))
    for sec, fields in SECRET_FIELDS.items():
        for f in fields:
            cfg[sec]["has_" + f] = bool(cfg[sec].get(f))
            cfg[sec][f] = ""
    cfg["has_backup_password"] = bool(cfg["backup_password"])
    cfg["backup_password"] = ""
    return cfg


def clean_settings(d, panel=""):
    """Validate the settings form. -> (new_settings, error). Empty secret fields keep the saved value."""
    old = store.panel_backup(panel or store.DEFAULT_PANEL_ID)
    new = json.loads(json.dumps(old))
    if not isinstance(d, dict):
        return None, "Invalid settings"
    new["enabled"] = bool(d.get("enabled"))
    t = str(d.get("time", old["time"]))
    if not TIME_RE.match(t):
        return None, "Time must be HH:MM, for example 02:00"
    new["time"] = t
    days = sorted({int(x) for x in d.get("days", old["days"]) if str(x).isdigit() and 0 <= int(x) <= 6})
    if new["enabled"] and not days:
        return None, "Choose at least one day"
    new["days"] = days
    kinds = [k for k in ("rsc", "backup") if k in (d.get("kinds") or [])]
    if new["enabled"] and not kinds:
        return None, "Choose at least one backup type (.rsc or .backup)"
    new["kinds"] = kinds
    new["routers"] = [str(r) for r in (d.get("routers") or [])
                      if str(r) in store.STATE["routers"]
                      and (panel in ("", "*") or store.STATE["routers"][str(r)].get("panel") == panel)]
    days_keep = to_int(d.get("retention_days"), old["retention_days"])
    if not 1 <= days_keep <= 3650:
        return None, "Keep local backups for 1-3650 days"
    new["retention_days"] = days_keep
    new["sensitive"] = bool(d.get("sensitive", True))
    pw = str(d.get("backup_password") or "")
    if d.get("clear_backup_password"):
        new["backup_password"] = ""
    elif pw:
        if not PASS_RE.match(pw):
            return None, "Backup file password: letters, digits and _ . @ # % + = - only (max 64)"
        new["backup_password"] = pw
    for sec, fields in (("email", ("host", "port", "security", "user", "from", "to", "password")),
                        ("gdrive", ("client_id", "client_secret", "refresh_token", "folder")),
                        ("webdav", ("url", "user", "password"))):
        src = d.get(sec) or {}
        new[sec]["enabled"] = bool(src.get("enabled"))
        for f in fields:
            if f not in src:
                continue
            v = str(src.get(f, "")).strip()
            if f in SECRET_FIELDS.get(sec, ()) and not v:
                continue
            new[sec][f] = v if f != "port" else to_int(v, 587)
    new["telegram"]["enabled"] = bool((d.get("telegram") or {}).get("enabled"))
    e = new["email"]
    if e["enabled"]:
        if not (e["host"] and e["to"]) or "@" not in e["to"].split(",")[0]:
            return None, "E-mail: enter the SMTP server and a valid receiver address"
        if e["security"] not in ("starttls", "ssl", "none"):
            return None, "E-mail security must be STARTTLS, SSL or none"
    if new["gdrive"]["enabled"] and not all(new["gdrive"][k] for k in ("client_id", "client_secret", "refresh_token")):
        return None, "Google Drive: client ID, client secret and refresh token are required"
    w = new["webdav"]
    if w["enabled"] and not w["url"].lower().startswith(("https://", "http://")):
        return None, "WebDAV: the folder URL must start with https://"
    return new, None


def _notify(results, removed, panel=""):
    from .alerts import ALERTS
    bad = [r for r in results if r["errors"] or any(not d["ok"] for d in r["deliveries"])]
    fields = {"Routers": len(results), "Failed": len(bad)}
    for r in bad[:8]:
        errs = r["errors"] + [f"{d['dest']}: {d['error']}" for d in r["deliveries"] if not d["ok"]]
        fields[r["router"]] = "; ".join(errs)[:200]
    if bad:
        ALERTS.emit("backup", "MikroTik backup finished with problems", fields, "warning", panel=panel)
    else:
        ALERTS.emit("backup", "MikroTik backup completed", fields, "ok", panel=panel)


def start_async(routers, kinds, trigger="manual", panel=""):
    """Start a run in the background. False when one is already running."""
    if JOB["running"]:
        return False
    threading.Thread(target=run_many, args=(routers, kinds, trigger, _notify, panel), name="backup-run", daemon=True).start()
    time.sleep(0.05)
    return True


def scheduler_loop():
    while True:
        try:
            now = now_local()
            for pid in list(STATE_PANELS()):
                cfg = store.panel_backup(pid)
                if due(cfg, now) and not JOB["running"]:
                    cfg["last_run"] = now.strftime("%Y-%m-%d")
                    store.save_config()
                    log.info("scheduled backup starting for panel %s", pid)
                    run_many(targets(cfg, pid), list(cfg["kinds"]), "schedule", _notify, pid)
                    break
        except Exception:
            log.exception("backup scheduler")
        time.sleep(30)


def STATE_PANELS():
    return list((store.STATE.get("panels") or {store.DEFAULT_PANEL_ID: {}}).keys())


def start_scheduler():
    threading.Thread(target=scheduler_loop, name="worker-backup", daemon=True).start()
