"""Run the UI against simulated devices (no MikroTik / OLT needed):  python tests/demo_server.py
Uses a throw-away config + database, login admin / Demo-pass-123."""
import os, random, sys, tempfile, time
tmp = tempfile.mkdtemp(prefix="ispmon-demo-")
os.environ.update(ISPMON_CONFIG=os.path.join(tmp, "config.json"), ISPMON_DB=os.path.join(tmp, "h.db"), ISPMON_NO_WORKERS="1")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as A
from monitor import engine, mikrotik, olt, store, util
from werkzeug.security import generate_password_hash

random.seed(7)
store.STATE["users"]["admin"]["password_hash"] = generate_password_hash("Demo-pass-123")
store.STATE["routers"] = {"Core-Dhaka": {"ip": "10.0.0.1", "port": 8728, "user": "api", "pass": "x"},
                          "Edge-Mirpur": {"ip": "10.0.1.1", "port": 8728, "user": "api", "pass": "x"}}
store.STATE["olts"] = {"Mirpur-OLT": {"ip": "10.0.5.2", "brand": "BDCOM EPON", "port": 161, "community": "public"}}
store.STATE["hosts"] = [{"id": "h1", "name": "Google DNS", "ip": "8.8.8.8", "type": "icmp", "port": None, "enabled": True},
                        {"id": "h2", "name": "BDIX Gateway", "ip": "10.9.9.9", "type": "icmp", "port": None, "enabled": True},
                        {"id": "h3", "name": "Billing server", "ip": "10.0.0.20", "type": "tcp", "port": 443, "enabled": True}]
store.STATE["settings"]["poll"].update(pppoe=15, iface=10, hosts=10, olt=30)
store.STATE["settings"]["alerts"]["confirm_cycles"] = 1
store.STATE["users"]["limited"] = {"password_hash": generate_password_hash("Demo-pass-123"), "role": "operator", "created": 0, "routers": ["Edge-Mirpur"]}
store.STATE["onus"] = {"Mirpur-OLT|EPON0/1:1": {"customer": "Rahim Uddin", "username": "user001@edge", "mac": "", "note": "Mirpur 10"},
                       "Mirpur-OLT|EPON0/1:2": {"customer": "Karim Sheikh", "username": "user002@edge", "mac": "", "note": ""},
                       "Mirpur-OLT|EPON0/3:2": {"customer": "Sumon Mia", "username": "user003@core", "mac": "", "note": ""}}

up = {n: set(range(300)) for n in store.STATE["routers"]}
def fake_router(info):
    name = "Core-Dhaka" if info["ip"] == "10.0.0.1" else "Edge-Mirpur"
    if random.random() < .5 and len(up[name]) > 250: up[name].discard(random.randrange(300))
    if random.random() < .5: up[name].add(random.randrange(300))
    secrets = [{"name": f"user{i:03d}@{name[:4].lower()}", "service": "pppoe", "profile": random.choice(["5M", "10M", "20M"]), "disabled": "true" if i % 97 == 0 else "false", "comment": f"Mirpur block {i % 12}"} for i in range(320)]
    act = [{"name": s["name"], "address": f"172.16.{i // 250}.{i % 250 + 2}", "caller-id": "AA:BB:CC:%02X:%02X:%02X" % (i // 256, i % 256, 7), "uptime": f"{i % 20}h{i % 60}m", "service": "pppoe"} for i, s in enumerate(secrets) if i in up[name]]
    return ({"identity": name, "version": "7.14.3", "uptime": "21d4h", "board": "CCR2004", "cpu_load": random.randint(3, 40), "mem_used_pct": 41.5}, mikrotik.build_pppoe_rows(secrets, act))
cnt = {}
def fake_ifaces(info):
    out = []
    for n, c, sp in [("sfp-sfpplus1", "UPSTREAM-BTCL", 10000), ("sfp-sfpplus2", "UPSTREAM-IIG", 10000), ("ether1", "to OLT", 1000), ("ether2", "to Edge", 1000), ("vlan100-pppoe", "PPPoE vlan", 1000), ("ether8", "spare", 1000)]:
        k = (info["ip"], n); cnt[k] = cnt.get(k, (5e9, 2e9)); rx, tx = cnt[k]
        if n != "ether8": cnt[k] = (rx + random.randint(5, 90) * 1e6, tx + random.randint(1, 30) * 1e6)
        out.append({"name": n, "type": "ether", "comment": c, "running": n != "ether8", "disabled": False, "mtu": 1500, "rx": int(cnt[k][0]), "tx": int(cnt[k][1]), "parent": "", "speed": sp})
    return out
def fake_torch(info, iface, duration=3):
    u = "172.16.0.5"; return [{"src": u, "dst": ip, "sport": "5555", "dport": p, "proto": "tcp", "bps": random.randint(1, 900) * 1000} for ip, p in [("142.250.4.1", "443"), ("31.13.70.1", "443"), ("104.16.1.1", "443")]] + \
        [{"src": ip, "dst": u, "sport": p, "dport": "5555", "proto": "tcp", "bps": random.randint(1, 20000) * 1000} for ip, p in [("142.250.4.1", "443"), ("31.13.70.1", "443"), ("151.101.1.1", "443"), ("23.45.1.1", "80")]]
def fake_health(info):
    return {"identity": "Core-Dhaka", "board": "CCR2004-1G-12S+2XS", "version": "7.14.3", "cpu_model": "ARM64", "cpu_freq": "1700", "cpu_load": 12, "cpu_count": 4, "uptime": "21d4h", "free_memory": 2_000_000_000, "total_memory": 4_000_000_000,
            "mem_used_pct": 50.0, "hdd_used_pct": 18.0, "cores": [{"load": 10, "irq": "0%"}] * 4, "health": [{"name": "temperature", "value": "47", "type": "C"}, {"name": "voltage", "value": "24", "type": "V"}],
            "sfp": [{"interface": "sfp-sfpplus1", "model": "SFP-10G-LR", "vendor": "FS", "temp": "38", "voltage": "3.3", "tx": "-2.1", "rx": "-8.4", "status": "link-ok", "rate": "10Gbps"},
                    {"interface": "sfp-sfpplus2", "model": "SFP-10G-LR", "vendor": "FS", "temp": "41", "voltage": "3.3", "tx": "-2.4", "rx": "-28.9", "status": "link-ok", "rate": "10Gbps"}]}
def fake_olt(info):
    names = ["Rahim Uddin", "Karim Sheikh", "", "Sumon Mia", "", "Jahid Hasan", "Nasrin Akter", ""]
    onus, rows = [], []
    for i in range(1, 9):
        on = 0
        for n in range(1, 7):
            off = (i == 5) or (i == 3 and n == 2)
            on += not off
            onus.append({"key": f"EPON0/{i}:{n}", "port": f"EPON0/{i}", "onu": n, "if_index": "1", "status": "OFFLINE" if off else "ONLINE",
                         "mac": f"00:1E:5A:0{i}:00:0{n}", "rx": None if off else round(-17 - random.random() * 12, 1), "tx": None if off else 2.1,
                         "temp": None if off else 41.5, "volt": None if off else 3.3, "dist": 600 + i * 90 + n * 7})
        rows.append({"port": f"EPON0/{i}", "status": "DOWN" if i == 5 else "UP", "total": 6, "online": on, "offline": 6 - on, "distance": 700 + i * 90})
    return {"sysname": "MIRPUR-OLT", "uptime_s": 86400 * 40, "rows": rows, "onus": onus, "warnings": []}
mikrotik.torch_with_own = lambda info, iface, duration=3: (fake_torch(info, iface, duration), {'10.250.1.1'})
mikrotik.fetch_router, mikrotik.fetch_interfaces_raw, mikrotik.torch, mikrotik.fetch_health, olt.poll = fake_router, fake_ifaces, fake_torch, fake_health, fake_olt
engine.check_host = lambda h: None if h["ip"] == "10.9.9.9" else round(random.uniform(2, 30), 1)
util.resolve_many = engine.resolve_many = lambda ips, **k: {i: "edge-" + i.replace(".", "-") + ".example.net" for i in ips}
engine.geoip_many = lambda ips: {i: "United States (US)" for i in ips}
engine.latency_many = lambda ips: {i: "14.2 ms" for i in ips}
engine.icmp_ping = lambda *a, **k: 4.3
def _seed_top():
    from monitor import topsites as ts, store
    store.init_db()
    import time
    now = time.time()
    data = {"142.250.4.0/24": (15169, "Google LLC", 5100), "157.240.1.0/24": (32934, "Meta", 2400), "23.1.1.0/24": (20940, "Akamai", 700),
            "104.16.1.0/24": (13335, "Cloudflare", 590), "103.9.9.0/24": (45000, "Summit Communications Ltd", 520), "5.5.5.0/24": (1, "Other Net", 8100)}
    ts.save_hits("BD_Technology", {p: v[2] for p, v in data.items()}, now)
    ts.resolve_pending(lambda ps: {p: (data[p][0], data[p][1]) for p in ps})
    ts.STATUS["last"] = int(now)


_seed_top()

if __name__ == "__main__":
    engine.start_workers()
    print("Demo on http://127.0.0.1:%s  (admin / Demo-pass-123)" % os.environ.get("PORT", "5055"))
    A.app.run("127.0.0.1", int(os.environ.get("PORT", "5055")), threaded=True)
