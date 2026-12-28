"""OLT polling over SNMP: PON ports, ONUs, optical power, customer mapping.

Brands
  * C-Data EPON/GPON   - vendor ONU tables (status + distance), indexed pon.onu
  * BDCOM / Hioso / Generic - ONUs are interfaces named like "EPON0/1:3" in ifTable; optional per-ONU
                         columns (MAC, Rx power ...) are indexed by ifIndex

Column OIDs come from the vendor MIBs (BDCOM EPON: NMS-EPON-ONU.MIB / NMS-OPTICAL-PORT-MIB.mib,
BDCOM GPON: NMS-GPON-MIB.mib, plus the BDCOM FDB/user MAC tables for learned customer router MACs).
"Auto-detect" walks the OLT's own enterprise tree, finds the tables that are indexed by the ONU interfaces
and classifies them from their real values (MAC, optical power ...). The admin confirms and the OIDs are
stored per OLT. The SNMP explorer shows raw answers.
"""
import re

from . import oidbook
from .snmp import SnmpClient, SnmpError, OctetStr
from .util import to_int

IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_OPER = "1.3.6.1.2.1.2.2.1.8"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"
SYS_OBJID = "1.3.6.1.2.1.1.2.0"

CDATA = {
    "C-Data EPON": ("1.3.6.1.4.1.17409.2.3.4.1.1.8", "1.3.6.1.4.1.17409.2.3.4.1.1.15"),
    "C-Data GPON": ("1.3.6.1.4.1.17409.2.8.4.1.1.7", "1.3.6.1.4.1.17409.2.8.4.1.1.9"),
}
ONU_ONLINE_CODES = {1}   # C-Data vendor doc: 1 = up, 2 = down, 3 = testing

# Official C-Data tables (C-Data "SNMPWALK OID" sheet + NSCRTV-FTTX-EPON/GPON-MIB).
# info table: indexed by the ONU device index (one number, PON and ONU packed together).
# optical table: indexed deviceIndex.cardIndex.portIndex, so it is matched by the first number.
CDATA_PROFILE = {
    "C-Data EPON": {"info": "1.3.6.1.4.1.17409.2.3.4.1.1", "opt": "1.3.6.1.4.1.17409.2.3.4.2.1",
                    "cols": {"desc": 2, "mac": 7, "status": 8, "dist": 15, "uptime": 18, "vendor": 25, "model": 26}},
    "C-Data GPON": {"info": "1.3.6.1.4.1.17409.2.8.4.1.1", "opt": "1.3.6.1.4.1.17409.2.8.4.4.1",
                    "cols": {"desc": 2, "sn": 3, "vendor": 5, "model": 6, "status": 7, "dist": 9, "uptime": 12}},
}
# MACs the OLT has learned behind each ONU (the customer's own router) - the same MAC MikroTik shows as PPPoE caller-id.
CDATA_USERMAC = {"C-Data EPON": "1.3.6.1.4.1.34592.1.3.100.12.2.1.1.3", "C-Data GPON": "1.3.6.1.4.1.17409.2.3.4.7.1.3"}
CDATA_OPT = {"rx": 4, "tx": 5, "bias": 6, "volt": 7, "temp": 8}   # centi-dBm, centi-dBm, centi-mA, centi-mV, centi-degC
PON_KEYWORDS = ("epon", "gpon", "xpon", "pon")

# BDCOM learned customer MAC tables (the customer's own PPPoE router MAC behind an ONU):
#   fdbReadByPortTable:  index ifIndex.vlanId.MAC(6 bytes)  -> MAC in value or in the last 6 index numbers
#   userFdbTable:        index moduleID.ifIndex             -> 8 MAC columns (ifUserFdbMacAddress1..8)
# Both are keyed by the ONU's ifIndex, the same index used by the ONU interface table.
BDCOM_FDB_MAC = "1.3.6.1.4.1.3320.152.1.1.3"
BDCOM_USER_FDB = tuple(f"1.3.6.1.4.1.3320.152.2.1.{n}" for n in range(3, 11))

# Extra ifIndex-keyed columns (the BDCOM defaults now live in oidbook.PRESETS, from the vendor MIBs).
IFINDEX_COLUMNS = {}
BRANDS = ["C-Data GPON", "C-Data EPON", "BDCOM EPON", "BDCOM GPON", "V-SOL GPON", "V-SOL EPON",
          "HSGQ GPON", "HSGQ EPON", "Hioso EPON", "Hioso GPON", "Haishuo EPON",
          "Syrotech GPON", "Syrotech EPON", "Generic"]
CUSTOM_COLUMNS = ("status", "rx", "tx", "temp", "volt", "mac", "dist", "sn", "desc")
INDEX_MODES = ("ifindex", "suffix", "first")

ONU_RE = re.compile(r"^(?P<port>.*?pon.*?\d.*?)\s*:\s*(?P<id>\d+)\s*$", re.I)
# Some OLTs (Syrotech GPON) name ONU interfaces GPON01ONU3 = slot 0, PON 1, ONU 3 (the PON port itself is GPON0/1)
ONU_ALT_RE = re.compile(r"^(?P<kind>[A-Za-z]*PON)(?P<slot>\d)/?(?P<pon>\d+)\s*ONU\s*(?P<id>\d+)$", re.I)


def match_onu_name(nm):
    """Interface name -> (pon_port_label, onu_number) or None. Handles EPON0/1:3 and GPON01ONU3."""
    nm = str(nm).strip().strip('"')
    m = ONU_RE.match(nm)
    if m:
        return m.group("port").strip(), int(m.group("id"))
    m = ONU_ALT_RE.match(nm)
    if m:
        return f"{m.group('kind').upper()}{int(m.group('slot'))}/{int(m.group('pon'))}", int(m.group("id"))
    return None


MAC_HEX = re.compile(r"^[0-9a-f]{12}$", re.I)


def normalise_brand(brand):
    b = (brand or "Generic").strip()
    if b in BRANDS:
        return b
    low = re.sub(r"[\s_-]", "", b.lower())
    for prefix, label in (("cdata", "C-Data"), ("bdcom", "BDCOM"), ("hioso", "Hioso"), ("haishuo", "Hioso"),
                          ("vsol", "V-SOL"), ("hsgq", "HSGQ"), ("syrotech", "Syrotech")):
        if low.startswith(prefix):
            return f"{label} " + ("EPON" if "epon" in low else "GPON")
    return "Generic"


# ------------------------------------------------------------------- value parsing
def norm_mac(v):
    """Return 'AA:BB:CC:DD:EE:FF' or '' for anything that is not a MAC address."""
    if v is None:
        return ""
    raw = getattr(v, "raw", None)
    if raw is not None and len(raw) == 6 and not re.fullmatch(rb"[0-9A-Fa-f:.\- ]{6}", raw):
        return ":".join(f"{x:02X}" for x in raw)
    s = re.sub(r"[^0-9a-fA-F]", "", str(v))
    if MAC_HEX.match(s):
        return ":".join(s[i:i + 2] for i in range(0, 12, 2)).upper()
    if raw is not None and len(raw) == 6:
        return ":".join(f"{x:02X}" for x in raw)
    return ""


def parse_power(raw, scale=None):
    """SNMP value -> dBm float, or None when the ONU reports nothing / a sentinel."""
    v = _num(raw)
    if v is None or v == 0:
        return None
    if scale:
        v = v * scale
    elif abs(v) >= 1000:
        v = v / 100.0
    elif abs(v) >= 100:
        v = v / 10.0
    return round(v, 2) if -50 <= v <= 15 else None


def gpon_serial(v):
    """GPON serial number: 4 ASCII vendor letters + 4 bytes shown as hex (e.g. CDTC1A2B3C4D)."""
    if v is None:
        return ""
    raw = getattr(v, "raw", None)
    if raw is None:
        return str(v).strip()
    if len(raw) == 8 and all(32 < b < 127 for b in raw[:4]) and not all(32 < b < 127 for b in raw[4:]):
        return raw[:4].decode() + raw[4:].hex().upper()
    if all(32 < b < 127 for b in raw):
        return raw.decode().strip()
    return raw.hex().upper()


def volt_volts(raw):
    """Working voltage in volts. The MIB says centi-mV but devices differ, so pick the unit that gives 1.5-15 V."""
    v = _num(raw)
    if v is None or v <= 0:
        return None
    for d in (1, 10, 100, 1000, 10000, 100000, 1000000):
        if 1.5 <= v / d <= 15:
            return round(v / d, 2)
    return None


def temp_celsius(raw):
    """Temperature in degC. MIB: centi-degree (4500 = 45.00). Small numbers are taken as whole degrees."""
    v = _num(raw)
    if v is None:
        return None
    if abs(v) >= 1500:
        v = v / 100.0
    elif abs(v) > 150:
        v = v / 10.0
    return round(v, 1) if -40 <= v <= 150 and v != 0 else None


_NUM_TEXT = re.compile(r"^\s*([-+]?\d+(?:\.\d+)?)\s*(?:dBm|dB|uW|mW|mV|V|mA|A|C|\u2103|\u00b0C|m)?\s*(?:\(.*\))?\s*$", re.I)


def _num(raw):
    """Number from an SNMP value. Some OLTs (V-SOL) send optical values as text such as '-17.25(dBm)'."""
    if raw is None:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        pass
    m = _NUM_TEXT.match(str(raw))
    return float(m.group(1)) if m else None


def parse_number(raw, scale=1.0, lo=-1e9, hi=1e9):
    v = _num(raw)
    if v is None:
        return None
    v = round(v * (scale or 1.0), 3)
    return v if lo <= v <= hi else None


def rx_level(dbm):
    """good / warn / bad for an ONU receive level (GPON/EPON class B+/PX20 budget)."""
    if dbm is None:
        return ""
    if dbm < -27 or dbm > -3:
        return "bad"
    if dbm < -25 or dbm > -8:
        return "warn"
    return "good"


def display_value(v):
    """Printable form of any SNMP value (for the explorer)."""
    raw = getattr(v, "raw", None)
    if raw is not None and any(b < 32 or b > 126 for b in raw):
        return raw.hex(":")
    return str(v)


# -------------------------------------------------------------------------- poll
def _walk_col(c, oid, warnings, name):
    try:
        return c.walk(oid, max_rows=20000, bulk=30)
    except SnmpError as e:
        warnings.append(f"{name}: {e}")
        return {}


def _six_octets(s):
    """Six bytes from an SNMP OCTET STRING or from six decimal index numbers."""
    raw = getattr(s, "raw", None)
    if isinstance(raw, (bytes, bytearray)) and len(raw) == 6:
        return ":".join(f"{x:02X}" for x in raw)
    if isinstance(s, (bytes, bytearray)) and len(s) == 6:
        return ":".join(f"{x:02X}" for x in s)
    s = str(s)
    try:
        if all(0 <= ord(ch) < 256 for ch in s) and len(s) >= 6:
            # latin-1 round-trip restores the original six bytes from the decoded OCTET STRING
            tail = s.encode("latin-1")[-6:]
            if tail and any(tail):
                return ":".join(f"{x:02X}" for x in tail)
    except UnicodeEncodeError:
        pass
    parts = s.split(".")
    if len(parts) >= 6 and all(p.isdigit() and int(p) < 256 for p in parts[-6:]):
        return ":".join(f"{int(p):02X}" for p in parts[-6:])
    return ""


def _user_macs(table, base):
    """{first index number (the ONU): [MAC, ...]} from a table of learned MACs. The MAC is the value, or - when the
    value is not a MAC - the last six numbers of the index."""
    out = {}
    for oid, v in table.items():
        parts = oid[len(base) + 1:].split(".")
        mac = norm_mac(v) or _six_octets(v)
        if not mac and len(parts) >= 7 and all(p.isdigit() and int(p) < 256 for p in parts[-6:]):
            mac = ":".join(f"{int(p):02X}" for p in parts[-6:])
        lst = out.setdefault(parts[0], [])
        if mac and mac not in lst and len(lst) < 16:
            lst.append(mac)
    return out


def _user_macs_by_second(table, base):
    """{second index number (the ifIndex): [MAC, ...]} for tables indexed moduleID.ifIndex (BDCOM userFdbTable)."""
    out = {}
    for oid, v in table.items():
        parts = oid[len(base) + 1:].split(".")
        if len(parts) < 2:
            continue
        mac = norm_mac(v) or _six_octets(v)
        if not mac and len(parts) >= 8 and all(p.isdigit() and int(p) < 256 for p in parts[-6:]):
            mac = ":".join(f"{int(p):02X}" for p in parts[-6:])
        lst = out.setdefault(parts[1], [])
        if mac and mac not in lst and len(lst) < 16:
            lst.append(mac)
    return out


def _bdcom_user_macs(c, warnings):
    """Learned customer router MACs per ONU ifIndex from BDCOM's FDB / user FDB tables."""
    um = {}
    fdb = _walk_col(c, BDCOM_FDB_MAC, warnings, "ONU learned MACs")
    for k, lst in _user_macs(fdb, BDCOM_FDB_MAC).items():
        um.setdefault(k, [])
        um[k] += [m for m in lst if m not in um[k]]
    for base in BDCOM_USER_FDB:
        t = _walk_col(c, base, [], "ONU user MACs")
        for k, lst in _user_macs_by_second(t, base).items():
            um.setdefault(k, [])
            um[k] += [m for m in lst if m not in um[k]]
    return um


def _by_index(table, base, mode="ifindex"):
    """{index: value}. ifindex mode keys by the last OID component, suffix mode by the whole suffix (pon.onu)."""
    out = {}
    for oid, v in table.items():
        suf = oid[len(base) + 1:]
        if mode == "suffix":
            key = suf
        elif mode == "first":    # optical tables indexed deviceIndex.card.port: match the ONU by the first number
            key = suf.split(".")[0]
        else:
            key = suf.rsplit(".", 1)[-1]
        if mode == "first":
            out.setdefault(key, v)
        else:
            out[key] = v
    return out

def _col_get(extra_map, spec, if_index):
    """Look up a column value for an ONU, respecting the column's index mode."""
    if not if_index or extra_map is None:
        return None
    mode = (spec or {}).get("index", "ifindex")
    suf = str(if_index)
    if mode == "suffix":
        key = suf
    elif mode == "first":
        key = suf.split(".")[0]
    else:
        key = suf.rsplit(".", 1)[-1]
    v = extra_map.get(key)
    if v is None and mode != "suffix":
        # some firmwares use a different key shape; try common fallbacks
        v = extra_map.get(suf) or extra_map.get(suf.rsplit(".", 1)[-1]) or extra_map.get(suf.split(".")[0])
    return v


def _columns_for(brand, info):
    """column -> {"oid", "scale", "index": ifindex|suffix, "online": [codes]} (built-in defaults + per-OLT settings)."""
    cols = {k: {"oid": oid, "scale": sc, "index": "ifindex", "online": []}
            for k, (oid, sc) in IFINDEX_COLUMNS.get(brand, {}).items()}
    for k, spec in oidbook.preset_for(brand).items():     # vendor MIB defaults (soft: see poll())
        if k not in cols:
            cols[k] = {**spec, "preset": True}
    for k, spec in (info.get("oids") or {}).items():       # per-OLT settings always win
        if k in CUSTOM_COLUMNS and isinstance(spec, dict) and spec.get("oid"):
            scale = spec.get("scale")
            cols[k] = {"oid": str(spec["oid"]).strip("."), "scale": float(scale) if scale not in (None, "") else None,
                       "index": spec.get("index") if spec.get("index") in INDEX_MODES else "ifindex",
                       "online": [int(x) for x in (spec.get("online") or []) if str(x).lstrip("-").isdigit()]}
    return cols


def nat(s):
    """Natural sort key: EPON0/2 before EPON0/10."""
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", str(s))]


BIG_INDEX = 4096     # ONU ids above this are encoded numbers (PON and ONU packed together), e.g. 16779009 = 0x01000701


def mib_decode(v):
    """NSCRTV EponDeviceIndex / GponDeviceIndex: OLT(8 bit) card(8) PON(8) ONU(8). -> (pon, onu) or None."""
    if not 256 <= v < (1 << 32):
        return None
    pon, onu = (v >> 8) & 0xFF, v & 0xFF
    return (pon, onu) if pon and onu else None


def locate_onus(suffixes, ports, mib=False):
    """Map each ONU table index to (pon_name, onu_number, inferred).

    * pon.onu style indexes (several components): PON = leading components, matched to a port by number.
    * One big encoded number: split it into PON bits + ONU bits. The split is only accepted when it
      reproduces the real PON ports - the PON part equals a PON's ifIndex (exact), or the number of
      distinct PON parts equals the number of PON ports (inferred, flagged in the UI).
    """
    by_number, if_index = {}, {}
    for ifx, pp in ports.items():
        n = re.findall(r"\d+", pp["port"])
        if n:
            by_number.setdefault(int(n[-1]), []).append(pp["port"])
        if str(ifx).isdigit():
            if_index[int(ifx)] = pp["port"]
    names = sorted({pp["port"] for pp in ports.values()}, key=nat)

    def by_num(pid):
        c = by_number.get(to_int(str(pid).split(".")[-1], -1), [])
        return c[0] if len(c) == 1 else f"PON {pid}"

    out, big = {}, {}
    decoded = {}
    if mib:   # vendor MIB layout, used only when every decoded PON number is a real PON port of this OLT
        decoded = {suf: mib_decode(to_int(suf, 0)) for suf in suffixes if "." not in suf}
        if not decoded or not all(d and len(by_number.get(d[0], [])) == 1 for d in decoded.values()):
            decoded = {}
    for suf in suffixes:
        parts = suf.split(".")
        dec = decoded.get(suf)
        if dec:   # exact, nothing inferred
            out[suf] = (by_num(dec[0]), dec[1], False)
        elif len(parts) >= 2:
            out[suf] = (by_num(".".join(parts[:-1])), to_int(parts[-1]), False)
        elif to_int(suf, 0) > BIG_INDEX:
            big[suf] = int(suf)
        else:
            out[suf] = ("PON 0", to_int(suf), False)
    if big:
        plan = None
        for bits in (8, 7, 6, 10, 12, 16):
            mask = (1 << bits) - 1
            groups = {v >> bits for v in big.values()}
            exact = {g: if_index.get(g << bits) or if_index.get(g) for g in groups}
            if all(exact.values()):
                plan = (bits, exact, False)
                break
            if names and len(groups) == len(names) and all(1 <= (v & mask) <= 255 for v in big.values()):
                plan = (bits, dict(zip(sorted(groups), names)), True)
                break
        for suf, v in big.items():
            if plan:
                bits, mapping, inferred = plan
                out[suf] = (mapping[v >> bits], v & ((1 << bits) - 1), inferred)
            else:
                out[suf] = (f"PON {v >> 8}", v & 0xFF, True)
    return out


def onus_in_iftable(descr):
    return any(match_onu_name(n) for n in descr.values())


def poll(info):
    """Return {"sysname","uptime_s","rows":[PON rows],"onus":[ONU rows],"warnings":[...]} or raise SnmpError."""
    ip, comm = info["ip"], info.get("community", "public") or "public"
    brand = normalise_brand(info.get("brand"))
    port = to_int(info.get("port"), 161) or 161
    warnings = []
    cdata = CDATA.get(brand)
    cols = _columns_for(brand, info)
    suffix_mode = bool(cols.get("status") and cols["status"]["index"] == "suffix")
    with SnmpClient(ip, comm, port=port, timeout=2.0, retries=1) as c:
        sysinfo = c.get(SYS_UPTIME, SYS_NAME, SYS_OBJID)  # raises SnmpTimeout when unreachable
        descr = c.walk(IF_DESCR, max_rows=20000, bulk=30)
        oper = c.walk(IF_OPER, max_rows=20000, bulk=30)
        legacy = cdata and not suffix_mode
        status_map = _walk_col(c, cdata[0], warnings, "ONU status") if legacy else {}
        dist_map = _walk_col(c, cdata[1], warnings, "ONU distance") if legacy else {}
        vend = {}
        prof = CDATA_PROFILE.get(brand)
        if legacy and prof and (status_map or not onus_in_iftable(descr)):
            for k, n in prof["cols"].items():
                if k in ("status", "dist"):
                    continue
                vend[k] = _by_index(_walk_col(c, f"{prof['info']}.{n}", warnings, f"ONU {k}"), f"{prof['info']}.{n}", "suffix")
            for k, n in CDATA_OPT.items():
                t = _walk_col(c, f"{prof['opt']}.{n}", warnings, f"ONU {k}")
                d = {}
                for suf, v in _by_index(t, f"{prof['opt']}.{n}", "suffix").items():
                    d.setdefault(suf.split(".")[0], v)
                vend[k] = d
            vend["usermac"] = _user_macs(_walk_col(c, CDATA_USERMAC[brand], warnings, "ONU user MACs"), CDATA_USERMAC[brand])
        extra = {k: _by_index(_walk_col(c, sp["oid"], warnings, k), sp["oid"], sp["index"]) for k, sp in cols.items()}
        if cols.get("status", {}).get("preset") and not extra.get("status"):
            # This firmware does not implement the MIB's status column: fall back to ifOperStatus, but keep the
            # other MIB columns (MAC / Rx / Tx / distance) which may still answer on this OLT.
            warnings.append(f"The {brand} MIB status column ({cols['status']['oid']}) returned nothing on this OLT, so the "
                            "ifTable was used. Press Auto-detect to find this firmware's own columns")
            cols.pop("status", None)
            extra.pop("status", None)
            suffix_mode = False
        if cdata and "usermac" not in vend:      # ONUs are interfaces: the learned customer MACs are still read
            um = {}
            for base in dict.fromkeys(CDATA_USERMAC.values()):
                for k, lst in _user_macs(_walk_col(c, base, [], "ONU user MACs"), base).items():
                    um.setdefault(k, [])
                    um[k] += [m for m in lst if m not in um[k]]
            vend["usermac"] = um
        if brand.startswith("BDCOM"):
            vend["usermac"] = _bdcom_user_macs(c, warnings)
        if cdata or brand.startswith("BDCOM"):
            n = sum(len(v) for v in vend.get("usermac", {}).values())
            if not n:
                warnings.append("The OLT returned no learned customer MACs (the OLT's FDB / 'User Mac' table), so ONUs "
                                "cannot be linked to PPPoE users automatically. Fill the ONU description with the PPPoE "
                                "username, or use Import customers")

    seen = oidbook.vendor_of(sysinfo.get(SYS_OBJID))
    want = brand.split()[0] if brand != "Generic" else ""
    if seen and want and want not in ("Syrotech", "Haishuo") and seen != want:
        warnings.append(f"This OLT identifies itself as {seen} (sysObjectID) but the brand is set to {brand}")
    ports, onus = {}, []
    for oid, name in descr.items():
        idx = oid.rsplit(".", 1)[-1]
        nm = str(name).strip().strip('"')
        up = to_int(oper.get(f"{IF_OPER}.{idx}"), 1) == 1
        m = match_onu_name(nm)
        if m and not suffix_mode:
            onus.append({"key": nm, "port": m[0], "onu": m[1], "if_index": idx,
                         "status": "ONLINE" if up else "OFFLINE"})
        elif m:
            continue
        elif any(k in nm.lower() for k in PON_KEYWORDS) and ":" not in nm:
            ports[idx] = {"port": nm, "oper": "UP" if up else "DOWN"}

    inferred_any = False
    if suffix_mode:   # ONU table indexed pon.onu, columns chosen by Auto-detect from the real device
        online = set(cols["status"]["online"])
        if not online:
            warnings.append("ONU status codes are not set: run Auto-detect and choose which status values mean online")
        place = locate_onus(extra["status"], ports, mib=bool(cdata) or brand.startswith("HSGQ"))
        for suf, val in extra["status"].items():
            pname, onu_no, inf = place[suf]
            inferred_any |= inf
            onus.append({"key": f"{pname}:{onu_no}", "port": pname, "onu": onu_no, "if_index": suf,
                         "status": "ONLINE" if to_int(val, -1) in online else "OFFLINE"})
    elif legacy and not onus:   # no ONU interfaces and nothing configured: built-in C-Data vendor table
        sufs = {oid[len(cdata[0]) + 1:]: oid for oid in status_map}
        place = locate_onus(sufs, ports, mib=True)
        for suf, oid in sufs.items():
            pname, onu_no, inf = place[suf]
            inferred_any |= inf
            dist = to_int(dist_map.get(f"{cdata[1]}.{suf}"), 0)
            row = {"key": f"{pname}:{onu_no}", "port": pname, "onu": onu_no, "if_index": suf,
                   "status": "ONLINE" if to_int(status_map[oid], -1) in ONU_ONLINE_CODES else "OFFLINE",
                   "dist": dist if dist > 0 else None}
            g = lambda k, key=suf: vend.get(k, {}).get(key)
            row["mac"] = norm_mac(g("mac"))
            row["sn"] = gpon_serial(g("sn")) if g("sn") is not None else ""
            row["desc"] = display_value(g("desc")).strip() if g("desc") is not None else ""
            row["vendor"] = display_value(g("vendor")).strip() if g("vendor") is not None else ""
            row["model"] = display_value(g("model")).strip() if g("model") is not None else ""
            first = suf.split(".")[0]
            row["user_macs"] = vend.get("usermac", {}).get(first, [])
            row["rx"] = parse_power(vend.get("rx", {}).get(first), 0.01)
            row["tx"] = parse_power(vend.get("tx", {}).get(first), 0.01)
            row["temp"] = temp_celsius(vend.get("temp", {}).get(first))
            row["volt"] = volt_volts(vend.get("volt", {}).get(first))
            onus.append(row)

    if inferred_any:
        warnings.append("ONU numbers carry the PON inside one big number. The PON was worked out from the number of "
                        "PON ports - check a few ONUs against the OLT and tell me if one is on the wrong PON")
    sc = lambda k, d=None: (cols.get(k) or {}).get("scale") or d
    for o in onus:
        o.setdefault("dist", None)
        i = o["if_index"]
        if "user_macs" not in o:
            o["user_macs"] = vend.get("usermac", {}).get(str(i), []) if i else []
        for k in ("mac", "sn", "desc", "vendor", "model"):
            o.setdefault(k, "")
        for k in ("rx", "tx", "temp", "volt"):
            o.setdefault(k, None)
        if i and "status" in extra and (cols.get("status") or {}).get("online"):
            v = _col_get(extra.get("status"), cols.get("status"), i)
            if v is not None:
                o["status"] = "ONLINE" if to_int(v, -1) in set(cols["status"]["online"]) else "OFFLINE"
        if i and "mac" in extra:
            v = _col_get(extra.get("mac"), cols.get("mac"), i)
            if v is not None:
                o["mac"] = norm_mac(v)
        if i and "rx" in extra:
            v = _col_get(extra.get("rx"), cols.get("rx"), i)
            if v is not None:
                o["rx"] = parse_power(v, sc("rx"))
        if i and "tx" in extra:
            v = _col_get(extra.get("tx"), cols.get("tx"), i)
            if v is not None:
                o["tx"] = parse_power(v, sc("tx"))
        if i and "temp" in extra:
            v = _col_get(extra.get("temp"), cols.get("temp"), i)
            if v is not None:
                o["temp"] = parse_number(v, sc("temp"), -40, 150) if sc("temp") else temp_celsius(v)
        if i and "volt" in extra:
            v = _col_get(extra.get("volt"), cols.get("volt"), i)
            if v is not None:
                o["volt"] = parse_number(v, sc("volt"), 0, 100) if sc("volt") else volt_volts(v)
        if i and "sn" in extra:
            v = _col_get(extra.get("sn"), cols.get("sn"), i)
            if v is not None:
                o["sn"] = gpon_serial(v)
        if i and "desc" in extra:
            v = _col_get(extra.get("desc"), cols.get("desc"), i)
            if v is not None:
                o["desc"] = display_value(v).strip()
        if i and "dist" in extra:
            v = _col_get(extra.get("dist"), cols.get("dist"), i)
            if v is not None:
                d = parse_number(v, sc("dist", 1), 1, 200000)
                o["dist"] = int(d) if d else o["dist"]
    onus.sort(key=lambda o: (nat(o["port"]), o["onu"]))

    stats = {}
    for o in onus:
        st_ = stats.setdefault(o["port"], {"total": 0, "online": 0, "offline": 0, "dist": []})
        st_["total"] += 1
        st_["online" if o["status"] == "ONLINE" else "offline"] += 1
        if o["dist"]:
            st_["dist"].append(o["dist"])
    by_name = {p["port"]: p for p in ports.values()}
    for name in stats:
        if name not in by_name:
            by_name[name] = {"port": name, "oper": "UP"}
    rows = []
    for name, p in sorted(by_name.items(), key=lambda kv: nat(kv[0])):
        st_ = stats.get(name, {"total": 0, "online": 0, "offline": 0, "dist": []})
        state = "DOWN" if p["oper"] == "DOWN" else ("UP" if st_["total"] else "EMPTY")
        rows.append({"port": name, "status": state, "total": st_["total"], "online": st_["online"],
                     "offline": st_["offline"], "distance": (sum(st_["dist"]) // len(st_["dist"])) if st_["dist"] else None})
    if not rows:
        raise SnmpError("Reachable, but no PON interfaces found (check brand / SNMP community)")
    if brand != "Generic" and not cdata and not onus:
        warnings.append("No ONU interfaces (names like EPON0/1:1) found in ifTable: press Auto-detect")
    uptime_s = (sysinfo.get(SYS_UPTIME) or 0) // 100
    return {"sysname": sysinfo.get(SYS_NAME) or "", "uptime_s": uptime_s, "rows": rows, "onus": onus,
            "warnings": warnings}


def explore(info, oid, limit=300):
    """Walk any subtree of the OLT (admin tool for finding the right OIDs)."""
    ip, comm = info["ip"], info.get("community", "public") or "public"
    with SnmpClient(ip, comm, port=to_int(info.get("port"), 161) or 161, timeout=3.0, retries=1) as c:
        res = c.walk(oid, max_rows=limit, bulk=20)
    return [{"oid": k, "value": display_value(v)} for k, v in res.items()]


def _classify(vals):
    """Describe a column from its real values. Returns dict(kind, suggest, samples, range, counts)."""
    macs = [norm_mac(v) for v in vals]
    nums = [_num(v) for v in vals]
    out = {"kind": "text", "suggest": "", "samples": [display_value(v) for v in vals[:3]]}
    if sum(bool(m) for m in macs) >= 0.8 * len(vals) and len(set(macs)) > 1:
        out.update(kind="mac", suggest="mac", samples=[m for m in macs if m][:3])
    elif all(n is not None for n in nums):
        out["kind"] = "number"
        distinct = sorted(set(nums))
        if len(distinct) <= 8 and all(float(n).is_integer() and 0 <= n <= 20 for n in distinct):
            counts = {}
            for n in nums:
                counts[int(n)] = counts.get(int(n), 0) + 1
            out.update(kind="status", suggest="status", counts=counts,
                       online_guess=[max(counts, key=counts.get)])
        else:
            nz = sorted(n for n in nums if n)
            if nz:
                out["range"] = [nz[0], nz[-1]]
                good = [p for p in (parse_power(n) for n in nz) if p is not None]
                if len(good) >= 0.7 * len(nz) and len(set(nz)) > 1:
                    out.update(kind="power", suggest="rx" if sorted(good)[len(good) // 2] < -5 else "tx")
    return out


def autodetect(info, max_rows=60000):
    """Find, from the OLT's real answers, which enterprise columns belong to the ONUs and what they hold.
    Works for ONUs that are interfaces (EPON0/1:3, columns indexed by ifIndex) and for ONU tables indexed
    pon.onu (typical for C-Data). Nothing is applied: the admin confirms."""
    ip, comm = info["ip"], info.get("community", "public") or "public"
    with SnmpClient(ip, comm, port=to_int(info.get("port"), 161) or 161, timeout=3.0, retries=1) as c:
        so = c.get("1.3.6.1.2.1.1.2.0").get("1.3.6.1.2.1.1.2.0") or ""
        descr = c.walk(IF_DESCR, max_rows=20000, bulk=30)
        onu_idx = {oid.rsplit(".", 1)[-1] for oid, n in descr.items() if match_onu_name(n)}
        parts = str(so).split(".")
        root = ".".join(parts[:7]) if str(so).startswith("1.3.6.1.4.1.") and len(parts) >= 7 else "1.3.6.1.4.1"
        table = c.walk(root, max_rows=max_rows, bulk=40, partial=True)
    out, mode = [], "ifindex"
    if onu_idx:
        cols = {}
        for oid, v in table.items():
            p = oid.rsplit(".", 1)
            if len(p) == 2:
                cols.setdefault(p[0], {})[p[1]] = v
        for col, data in cols.items():
            hit = [i for i in data if i in onu_idx]
            if len(hit) >= max(1, len(onu_idx) // 2):
                out.append({"oid": col, "rows": len(hit), "index": "ifindex", **_classify([data[i] for i in hit])})
        n_onus = len(onu_idx)
    else:   # ONUs are not interfaces: tables indexed by one encoded ONU number, or by pon.onu
        mode = "suffix"
        lasts = sorted(to_int(o.rsplit(".", 1)[-1], 0) for o in list(table)[:5000])
        depth = 1 if lasts and lasts[len(lasts) // 2] > BIG_INDEX else 2
        cols = {}
        for oid, v in table.items():
            p = oid.rsplit(".", depth)
            if len(p) == depth + 1:
                cols.setdefault(p[0], {})[".".join(p[1:])] = v
        sizes = sorted((len(d) for d in cols.values()), reverse=True)
        if not sizes or sizes[0] < 2:
            raise SnmpError("No ONU table found under the OLT's enterprise tree - use Explore SNMP and send the output")
        top = sizes[0]
        n_onus = top
        for col, data in cols.items():
            if len(data) >= 0.8 * top and len(data) >= 2:
                out.append({"oid": col, "rows": len(data), "index": "suffix", **_classify(list(data.values()))})
        # several small-number columns look like "status": suggest only the one that really splits the ONUs
        # (a minority differs, like a few offline ONUs), preferring the built-in C-Data status table
        cands = [c for c in out if c["kind"] == "status"]
        for c in cands:
            c["suggest"] = ""
        known = {v[0] for v in CDATA.values()}
        pick = next((c for c in cands if c["oid"] in known), None) or next(
            (c for c in cands if len(c["counts"]) > 1 and max(c["counts"].values()) < 0.98 * sum(c["counts"].values())), None)
        if pick:
            pick["suggest"] = "status"
    order = {"status": 0, "mac": 1, "power": 2, "number": 3, "text": 4}
    out.sort(key=lambda x: (order[x["kind"]], x["oid"]))
    return {"onus": n_onus, "mode": mode, "walked": len(table), "truncated": len(table) >= max_rows, "root": root,
            "columns": out[:50]}
