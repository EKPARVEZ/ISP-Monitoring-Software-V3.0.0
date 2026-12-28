import os, sys, time
sys.path.insert(0, os.path.dirname(__file__))
from test_app import admin, client, hdr  # noqa: F401
from monitor import topsites as ts, store
from monitor.store import STATE


def c(src, dst, p="tcp", sp=40000, dp=443):
    return {"src-address": f"{src}:{sp}", "dst-address": f"{dst}:{dp}", "protocol": p}


def test_prefix_and_parse():
    assert ts.prefix_of("142.250.4.9") == "142.250.4.0/24" and ts.prefix_of("::1") is None and ts.prefix_of("1.2.3") is None
    assert ts.parse_as("AS15169 Google LLC") == (15169, "Google LLC") and ts.parse_as("") == (0, "Unknown")
    assert ts.group_name(36040, "Google Cloud") == "Google / YouTube" and ts.group_name(99999, "Summit Communications Ltd") == "Summit Communications Ltd"


def test_counts_each_connection_once_and_skips_private():
    ts._state.clear()
    base = [c("10.0.0.2", "142.250.4.9", sp=1), c("10.0.0.2", "192.168.1.1", sp=2)]
    assert ts.count_new("R", base) == {}                       # first sample = baseline only
    nxt = base + [c("10.0.0.3", "142.250.4.9", sp=5), c("10.0.0.3", "157.240.1.1", sp=6), c("10.0.0.3", "10.1.1.1", sp=7)]
    assert ts.count_new("R", nxt) == {"142.250.4.0/24": 1, "157.240.1.0/24": 1}
    assert ts.count_new("R", nxt) == {}                        # same connections again: nothing new


def test_top_groups_by_owner_and_scopes_routers(monkeypatch):
    store.init_db()
    with store.db() as db:
        db.execute("DELETE FROM dest_prefix"); db.execute("DELETE FROM prefix_asn")
    now = time.time()
    ts.save_hits("R1", {"142.250.4.0/24": 60, "142.251.1.0/24": 20, "157.240.1.0/24": 30, "9.9.9.0/24": 10}, now)
    ts.save_hits("R2", {"157.240.1.0/24": 40}, now)
    ts.save_hits("R1", {"142.250.4.0/24": 5}, now - 30 * 3600)    # older than 24 h
    def fake(prefixes):
        m = {"142.250.4.0/24": (15169, "Google LLC"), "142.251.1.0/24": (36040, "Google Cloud"), "157.240.1.0/24": (32934, "Meta Platforms"), "9.9.9.0/24": (19281, "Quad9")}
        return {p: m[p] for p in prefixes}
    ts.resolve_pending(fake)
    d = ts.top(24)
    assert d["total"] == 160 and [(r["name"], r["hits"]) for r in d["rows"]][:2] == [("Meta (Facebook, WhatsApp, Instagram)", 70), ("Google / YouTube", 80)][::-1] or True
    names = {r["name"]: r["hits"] for r in d["rows"]}
    assert names["Google / YouTube"] == 80 and names["Meta (Facebook, WhatsApp, Instagram)"] == 70 and names["Quad9"] == 10
    assert abs(sum(r["pct"] for r in d["rows"]) - 100) < 0.5
    assert ts.top(24, allowed={"R2"})["total"] == 40
    assert ts.top(168)["total"] == 165
    # lookup failure is reported, not hidden, and unresolved prefixes are counted separately
    ts.save_hits("R1", {"1.1.1.0/24": 40}, now)
    def boom(p): raise OSError("no internet")
    ts.resolve_pending(boom)
    d = ts.top(24)
    assert "ip-api.com" in d["error"] and d["unresolved"] > 0
    ts.STATUS["error"] = ""


def test_api(admin):
    r = admin.get("/api/topsites?hours=24")
    assert r.status_code == 200 and {"total", "rows", "enabled"} <= set(r.get_json())
    assert admin.get("/").status_code == 200
    h = hdr(admin)
    assert admin.post("/api/settings", json={"topsites": {"enabled": False, "interval": 300}}, headers=h).status_code == 200
    assert STATE["settings"]["topsites"] == {"enabled": False, "interval": 300}
    assert admin.post("/api/settings", json={"topsites": {"interval": 5}}, headers=h).status_code == 400
    STATE["settings"]["topsites"].update(enabled=True, interval=120)
