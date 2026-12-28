"""Event log + Telegram delivery (queued, rate-limited, TLS-verified)."""
import html
import logging
import queue
import threading
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import requests

from . import store

log = logging.getLogger("ispmon.alerts")

CATEGORY_FLAG = {
    "pppoe": "notify_pppoe", "iface": "notify_iface", "olt": "notify_olt",
    "host": "notify_hosts", "router": "notify_router", "attack": "notify_attack", "health": "notify_health",
}
CUSTOMER_CATEGORIES = {"pppoe"}          # PPPoE / customer alerts -> customer group, everything else -> network group


def chat_for(category, tg):
    """Chat that receives this category. The network group is optional: empty = same chat as customers."""
    if category in CUSTOMER_CATEGORIES:
        return str(tg.get("chat_id", "")).strip()
    return str(tg.get("chat_id_network", "")).strip() or str(tg.get("chat_id", "")).strip()


LEVEL_ICON = {"critical": "🔴", "warning": "🟠", "ok": "🟢", "info": "ℹ️"}
PROXY_SCHEMES = ("http://", "https://", "socks5://", "socks5h://", "socks4://", "socks4a://")


def _proxies(proxy):
    proxy = (proxy or "").strip()
    return {"http": proxy, "https": proxy} if proxy else None


def valid_proxy(proxy):
    proxy = (proxy or "").strip()
    return not proxy or proxy.lower().startswith(PROXY_SCHEMES)


def telegram_call(token, method, params=None, proxy="", timeout=15):
    """Return (ok, payload_or_error, hint)."""
    if not token:
        return False, "Bot token is empty", "Create a bot with @BotFather and paste its token."
    try:
        r = requests.post(f"https://api.telegram.org/bot{token}/{method}", data=params or {},
                          proxies=_proxies(proxy), timeout=timeout)
        try:
            data = r.json()
        except ValueError:
            return False, f"HTTP {r.status_code}", ""
        if data.get("ok"):
            return True, data.get("result"), ""
        desc = data.get("description", f"HTTP {r.status_code}")
        hint = ""
        if r.status_code == 401:
            hint = "The bot token is invalid or revoked."
        elif r.status_code == 400 and "chat not found" in desc.lower():
            hint = "Open the bot in Telegram and press Start (or add it to the group) first."
        elif r.status_code == 403:
            hint = "The bot was blocked or removed from the chat."
        elif r.status_code == 429:
            hint = "Telegram rate limit reached; wait a moment."
        err = {"description": desc, "retry_after": (data.get("parameters") or {}).get("retry_after", 0)}
        return False, err["description"], hint if not err["retry_after"] else f"{hint} retry_after={err['retry_after']}"
    except requests.exceptions.SSLError as e:
        return False, f"TLS error: {e}", "Server clock or CA store is wrong; TLS verification stays enabled."
    except requests.exceptions.ProxyError as e:
        return False, f"Proxy error: {e}", "Check the proxy address / credentials."
    except requests.exceptions.RequestException as e:
        return False, f"Network error: {e}", "Telegram may be blocked from this server - set a proxy in Settings."


def now_local():
    """Current time in the configured timezone (server clock may be UTC)."""
    try:
        return datetime.now(ZoneInfo(store.panel_settings(store.scoped_panel()).get("timezone") or "Asia/Dhaka"))
    except Exception:
        return datetime.now()


class AlertManager:
    def __init__(self):
        self.q = queue.Queue(maxsize=500)
        self.stats = {"sent": 0, "failed": 0, "last_error": "", "last_ok": 0}
        self._thread = None
        self._lock = threading.Lock()

    def start(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._thread = threading.Thread(target=self._worker, name="telegram", daemon=True)
            self._thread.start()

    # ----------------------------------------------------------------- public
    def emit(self, category, title, fields=None, level="critical", text=None, router=None, panel=""):
        """Record an event and (if enabled) deliver it to Telegram.
        Events are tagged with the owning panel so panels cannot read each other's history."""
        now = int(time.time())
        fields = fields or {}
        plain = text or "\n".join(f"{k}: {v}" for k, v in fields.items())
        rname = router or fields.get("Router")
        rinfo = store.STATE["routers"].get(rname) if rname else None
        if not panel:
            if rinfo:
                panel = str(rinfo.get("panel") or "")[:48]
            elif fields.get("OLT"):
                panel = str((store.STATE["olts"].get(str(fields["OLT"])) or {}).get("panel") or "")[:48]
            elif fields.get("Host"):
                hn = str(fields["Host"])
                h = next((x for x in store.STATE["hosts"] if x.get("name") == hn or x.get("ip") == hn), None)
                panel = str((h or {}).get("panel") or "")[:48]
        panel = str(panel or "")[:48]
        tg = store.panel_telegram(panel) if panel else store.STATE["telegram"]
        flag = CATEGORY_FLAG.get(category)
        chat = chat_for(category, tg)
        router_off = bool(rinfo) and not rinfo.get("tg_alerts", True)
        if rinfo and str(rinfo.get("tg_chat_id", "")).strip():
            chat = str(rinfo["tg_chat_id"]).strip()
        will_send = bool(tg.get("enabled") and tg.get("token") and chat and not router_off
                         and (flag is None or tg.get(flag, True)))
        try:
            with store.db() as c:
                cur = c.execute(
                    "INSERT INTO alert_log(ts,category,message,delivered,error,level,title,panel) VALUES (?,?,?,?,?,?,?,?)",
                    (now, category, plain, -1, "" if will_send else (f"not sent (Telegram alerts are off for router {rname})" if router_off
                                              else "not sent (Telegram off / category muted)"),
                     level, title, panel))
                row_id = cur.lastrowid
        except Exception:
            log.exception("could not log event")
            row_id = None
        log.info("[%s/%s] %s %s", category, level, title, plain.replace("\n", " | "))
        if will_send:
            body = f"{LEVEL_ICON.get(level, '')} <b>{html.escape(title)}</b>\n"
            if fields:
                body += "\n" + "\n".join(f"<b>{html.escape(str(k))}:</b> {html.escape(str(v))}"
                                         for k, v in fields.items())
            elif text:
                body += "\n" + html.escape(text)
            body += f"\n<b>Time:</b> {now_local().strftime('%Y-%m-%d %H:%M:%S')}"
            try:
                self.q.put_nowait((row_id, body, chat, panel))
            except queue.Full:
                self._mark(row_id, 0, "queue full - alert dropped")

    def send_test(self, token, chat_id, proxy, label=""):
        ok, res, hint = telegram_call(token, "getMe", proxy=proxy)
        if not ok:
            return {"error": res, "hint": hint}
        bot = (res or {}).get("username", "bot")
        if not chat_id:
            return {"error": "Chat ID is empty", "hint": "Use 'Detect Chat ID' after pressing Start in the bot."}
        ok, res, hint = telegram_call(
            token, "sendMessage",
            {"chat_id": chat_id, "parse_mode": "HTML",
             "text": f"🔔 <b>ISP Monitor Pro</b>\nTest alert{label} - Telegram delivery works."}, proxy)
        if not ok:
            return {"error": res, "hint": hint}
        return {"status": "ok", "bot": bot}

    def detect_chats(self, token, proxy):
        ok, me, hint = telegram_call(token, "getMe", proxy=proxy)
        if not ok:
            return {"error": me, "hint": hint}
        bot = (me or {}).get("username", "your bot")
        ok, res, hint = telegram_call(token, "getUpdates", {"timeout": 0, "limit": 100}, proxy)
        if not ok and "webhook" in str(res).lower():
            # Bot has a webhook configured; getUpdates is blocked until it is removed.
            telegram_call(token, "deleteWebhook", {"drop_pending_updates": "false"}, proxy)
            ok, res, hint = telegram_call(token, "getUpdates", {"timeout": 0, "limit": 100}, proxy)
        if not ok:
            return {"error": res, "hint": hint}
        chats = {}
        for u in res or []:
            for key in ("message", "channel_post", "my_chat_member", "edited_message",
                        "group_chat_created", "supergroup_chat_created"):
                m = u.get(key)
                if m and m.get("chat"):
                    ch = m["chat"]
                    chats[ch["id"]] = ch.get("title") or " ".join(
                        x for x in (ch.get("first_name"), ch.get("last_name")) if x) or ch.get("username", "")
        if not chats:
            return {"error": "No chats found",
                    "hint": f"Open @{bot} in Telegram and send /start (or add it to your group and post a message), then click Detect Chat ID again. You can also paste the numeric Chat ID directly into the Chat ID box."}
        return {"bot": bot, "chats": [{"id": k, "name": v} for k, v in chats.items()]}

    # ---------------------------------------------------------------- internal
    def _mark(self, row_id, delivered, error=""):
        if row_id is None:
            return
        try:
            with store.db() as c:
                c.execute("UPDATE alert_log SET delivered=?, error=? WHERE id=?", (delivered, error[:300], row_id))
        except Exception:
            log.exception("could not update event")

    def _worker(self):
        while True:
            row_id, body, chat, panel = self.q.get()
            tg = store.panel_telegram(panel) if panel else store.STATE["telegram"]
            err = ""
            for attempt in range(3):
                ok, res, hint = telegram_call(tg.get("token", ""), "sendMessage",
                                              {"chat_id": chat, "text": body,
                                               "parse_mode": "HTML", "disable_web_page_preview": "true"},
                                              tg.get("proxy", ""))
                if ok:
                    self.stats["sent"] += 1
                    self.stats["last_ok"] = int(time.time())
                    self._mark(row_id, 1, "")
                    err = ""
                    break
                err = f"{res} {hint}".strip()
                if "retry_after=" in hint:
                    try:
                        time.sleep(min(30, int(hint.split("retry_after=")[1])))
                    except ValueError:
                        time.sleep(3)
                else:
                    time.sleep(2 * (attempt + 1))
            if err:
                self.stats["failed"] += 1
                self.stats["last_error"] = err
                self._mark(row_id, 0, err)
            time.sleep(1.1)  # Telegram: max ~1 msg/s per chat


ALERTS = AlertManager()
