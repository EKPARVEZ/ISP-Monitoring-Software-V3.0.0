"""Read vendor MIB files (SMIv1 / SMIv2 text) and suggest which columns hold ONU data.

Used by:
  * the OLT page  ->  "Scan MIB" (admin), and
  * tools/mib2oid.py (command line, any size of MIB, several files at once).

It is a pragmatic reader, not a full SMI compiler: it finds OBJECT-TYPE / OBJECT IDENTIFIER definitions, resolves their
numeric OIDs, and ranks the ONU-related columns by name, table and access. The admin always confirms the result - nothing
is applied automatically, and an OID found here is "from the MIB document" until it has been checked on a real OLT.
"""
import re

from . import oidbook

ROOTS = {"iso": "1", "org": "1.3", "dod": "1.3.6", "internet": "1.3.6.1", "mgmt": "1.3.6.1.2", "mib-2": "1.3.6.1.2.1",
         "private": "1.3.6.1.4", "enterprises": "1.3.6.1.4.1", "experimental": "1.3.6.1.3"}
KINDS = r"OBJECT-TYPE|OBJECT IDENTIFIER|MODULE-IDENTITY|OBJECT-IDENTITY"
DEF = re.compile(r"^[ \t]*([A-Za-z][\w-]*)[ \t]+(" + KINDS + r")\b(.*?)::=\s*\{\s*([A-Za-z][\w-]*)\s+(\d+(?:\s+\d+)*)\s*\}",
                 re.S | re.M)
ENUM = re.compile(r"([A-Za-z][\w-]*)\s*\(\s*(-?\d+)\s*\)")
MAX_BYTES = 40 * 1024 * 1024


def parse(text):
    """{name: {parent, nums, syntax, access, units, index, enum, kind}} for one MIB module."""
    t = text.replace("\r", "")
    t = re.sub(r"--[^\n]*", "", t)
    t = re.sub(r"\bIMPORTS\b.*?;", "", t, count=1, flags=re.S)
    objs = {}
    for m in DEF.finditer(t):
        name, kind, body, parent, nums = m.groups()
        syn = re.search(r"SYNTAX\s+(.*?)(?=\s*(?:UNITS|MAX-ACCESS|ACCESS|STATUS)\b)", body, re.S)
        acc = re.search(r"(?:MAX-ACCESS|ACCESS)\s+([\w-]+)", body)
        units = re.search(r'UNITS\s+"([^"]*)"', body)
        idx = re.search(r"INDEX\s*\{([^}]*)\}", body)
        syntax = re.sub(r"\s+", " ", syn.group(1)).strip() if syn else ""
        objs[name] = {
            "parent": parent, "nums": nums.split(), "kind": kind, "syntax": syntax,
            "access": acc.group(1) if acc else "", "units": units.group(1) if units else "",
            "index": [x.strip() for x in idx.group(1).split(",")] if idx else [],
            "enum": {n: int(v) for n, v in ENUM.findall(syntax)} if "{" in syntax else {},
        }
    return objs


def resolve(objs, name, _d=0):
    if name in ROOTS:
        return ROOTS[name]
    o = objs.get(name)
    if not o or _d > 40:
        return None
    base = resolve(objs, o["parent"], _d + 1)
    return None if base is None else base + "." + ".".join(o["nums"])


def load(texts):
    """Merge several MIB texts; returns ({name: obj}, {name: oid})."""
    objs = {}
    for t in texts:
        objs.update(parse(t))
    return objs, {n: resolve(objs, n) for n in objs}


# column kind -> (name must match, name must not match)
RULES = {
    "status": (r"(status|state|phase|sta)$|runstate|linestatus|onlinestatus|operationstatus", r"admin|omcc|config|match|auth|swdl|sfp|alarm|rowstatus|change|gasp|enable|opera?tionalstate$|bind|reason|time|fec|check|protect|laser|maclearning|opticalrxpowerlinkstatus|ponport"),
    "rx": (r"(rx|recei?ve?d?|recieve).*(pow|pwr|optic|lev)|rxpower|rxpwr|recievepower", r"thld|thresh|alarm|limit|high|low|olt|clear|enable|pon(port)?(received)?opticalpower$"),
    "tx": (r"(tx|trans|tramsmit).*(pow|pwr|optic)|txpower|txpwr", r"thld|thresh|alarm|limit|high|low|olt|clear|enable|bias"),
    "temp": (r"temp", r"alarm|thld|thresh|high|low|cpu|sys|fan|clear|enable|action|type"),
    "volt": (r"(?<!le)volt", r"alarm|thld|thresh|high|low|clear|enable|action|type|transceiver"),
    "mac": (r"(^|[a-z])mac(addr|address)?\d*$|physicalid|physaddress|oonumacaddress", r"filter|learn|age|vlan|conflict|bind|macnum|numofmac|table|allow|group|ischeck|checkonu|acl"),
    "dist": (r"dist|rtt", r"route|rip|peer|ripng|config|cfg|limit|max|min|(pon|onu|inx|no|id)$"),
    "sn": (r"(serial(num(ber)?)?|(^|[a-z])sn)\d*$", r"bind|password|loid|alarm|product"),
    "desc": (r"(desc(ription)?|name)\d*$", r"profile|file|host|vlan|user|group|pon|olt|sys|loid|vendor|model|type|bind|alarm"),
}
ONU_HINT = re.compile(r"onu|ont|gpon|epon|opm", re.I)
ONLINE_WORDS = re.compile(r"^(online|up|working|registered|active|normal)$", re.I)


def _is_column(objs, o):
    p = objs.get(o["parent"])
    return bool(p and (p["index"] or p["syntax"].endswith("Entry") or o["parent"].endswith("Entry")))


def _index_mode(entry_index):
    names = [x.lower() for x in entry_index]
    if any("ifindex" in n for n in names):
        return "ifindex"
    if len(names) == 3 and "card" in names[1] and "port" in names[2]:
        return "first"      # deviceIndex.card.port
    return "suffix"


def _scale(units):
    u = (units or "").lower()
    if "centi" in u:
        return 0.01
    if "deci" in u:
        return 0.1
    return None


def scan(texts, limit=6, family=""):
    """Suggest ONU columns. family "epon"/"gpon" prefers that technology when one MIB covers both. Returns {vendor, enterprise, objects, unresolved, columns: {kind: [candidate, ...]}}."""
    objs, oids = load(texts)
    resolved = {n: o for n, o in oids.items() if o}
    vendor = ent = None
    for o in resolved.values():
        if o.startswith(oidbook.ENT_PREFIX):
            ent = o[len(oidbook.ENT_PREFIX):].split(".")[0]
            vendor = oidbook.ENTERPRISES.get(ent)
            break
    out = {k: [] for k in RULES}
    for name, o in objs.items():
        oid = oids.get(name)
        if not oid or o["kind"] != "OBJECT-TYPE" or o["access"] in ("not-accessible", "accessible-for-notify", "write-only") \
                or not _is_column(objs, o):
            continue
        entry = objs.get(o["parent"], {})
        table = objs.get(entry.get("parent", ""), {})
        low = name.lower()
        for kind, (pos, neg) in RULES.items():
            if not re.search(pos, low) or re.search(neg, low):
                continue
            score = 0
            if ONU_HINT.search(name) or ONU_HINT.search(o["parent"]) or ONU_HINT.search(entry.get("parent", "")):
                score += 3
            if re.search(r"olt|uplink|system|sys[A-Z]|route|vlan", name):
                score -= 3
            if family == "gpon" and "gpon" in low:
                score += 2
            elif family == "epon" and "gpon" in low:
                score -= 3
            if o["access"] == "read-only":
                score += 1
            if kind in ("rx", "tx", "temp", "volt") and re.search(r"opt|opm|diag|onu", name + o["parent"], re.I):
                score += 1
            if score < 2:
                continue
            enum = o["enum"]
            scale = None if kind == "volt" else _scale(o["units"])   # voltage units vary (centi-mV...): auto-detected
            imode = _index_mode(entry.get("index", []))
            # BDCOM GPON/EPON ONU tables are keyed by the ONU's ifIndex (a single "device index" number).
            if ent == "3320" and imode == "suffix" and len(entry.get("index", [])) == 1 \
                    and re.search(r"(deviceindex|diid|ifindex)$", entry["index"][0], re.I):
                imode = "ifindex"
            cand = {"oid": oid, "name": name, "syntax": o["syntax"][:60], "units": o["units"], "access": o["access"],
                    "index": imode, "index_names": entry.get("index", []),
                    "scale": scale, "score": score}
            if kind == "status":
                online = sorted(v for n, v in enum.items() if ONLINE_WORDS.match(n))
                if not enum:
                    continue
                cand["enum"], cand["online"] = enum, online
            if kind in ("rx", "tx", "temp", "volt") and o["syntax"].upper().startswith("OCTET"):
                cand["note"] = "value is text (for example -17.2(dBm)); it is parsed automatically"
            out[kind].append(cand)
    for kind in out:
        out[kind].sort(key=lambda c: (-c["score"], c["oid"].count("."), c["oid"]))
        out[kind] = out[kind][:limit]
    return {"vendor": vendor, "enterprise": ent, "objects": len(objs), "unresolved": len(objs) - len(resolved),
            "columns": out}


def suggest_preset(result):
    """Best candidate per column in the same shape as the built-in catalogue (for a one-click apply)."""
    cols = {}
    for kind, cands in result["columns"].items():
        if cands:
            c = cands[0]
            cols[kind] = {"oid": c["oid"], "scale": c["scale"], "index": c["index"], "online": c.get("online", [])}
    return cols
