"""Vendor OID catalogue (from the MIB files), MIB scanner, Syrotech brands."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_snmp import FakeAgent, _bdcom_mib  # noqa: E402

from monitor import mibscan, olt, oidbook  # noqa: E402

IF_D, IF_O = "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.2.2.1.8"


def _ports(mib, names):
    mib.update({"1.3.6.1.2.1.1.3.0": 360000, "1.3.6.1.2.1.1.5.0": "T-OLT"})
    for i, n in enumerate(names, 1):
        mib[f"{IF_D}.{i}"] = n
        mib[f"{IF_O}.{i}"] = 1
    return mib


def test_brands_and_normalising():
    for b in ("V-SOL EPON", "V-SOL GPON", "HSGQ EPON", "HSGQ GPON", "Haishuo EPON", "Syrotech EPON", "Syrotech GPON"):
        assert b in olt.BRANDS and olt.normalise_brand(b) == b
    assert olt.normalise_brand("vsol gpon") == "V-SOL GPON"
    assert olt.normalise_brand("Syrotech epon") == "Syrotech EPON"
    assert olt.normalise_brand("hsgq-epon") == "HSGQ EPON"
    assert olt.normalise_brand("nonsense") == "Generic"


def test_catalogue_oids_are_well_formed_and_vendor_roots_match():
    for brand, p in oidbook.PRESETS.items():
        for col, spec in p["cols"].items():
            assert col in olt.CUSTOM_COLUMNS, (brand, col)
            assert spec["oid"].startswith("1.3.6.1.4.1."), (brand, col)
            assert spec["index"] in olt.INDEX_MODES
            vend = oidbook.vendor_of(spec["oid"])
            assert vend == p["vendor"], (brand, col, vend)
        if "status" in p["cols"]:
            assert p["cols"]["status"]["online"], brand       # an online code is always defined
    assert oidbook.vendor_of("1.3.6.1.4.1.37950.1.1.5") == "V-SOL" and oidbook.vendor_of("1.3.6.1.2.1") is None


def test_text_values_with_units():
    assert olt._num("-17.25(dBm)") == -17.25 and olt._num("41.5(C)") == 41.5 and olt._num(" 3.28 V") == 3.28
    assert olt._num("123456AABBCC") is None and olt._num("AA:BB:CC:DD:EE:FF") is None and olt._num("abc") is None
    assert olt.parse_power("-17.25(dBm)") == -17.25


def test_vsol_gpon_reads_status_and_optics_from_mib_oids():
    g = "1.3.6.1.4.1.37950.1.1.6.1.1"
    mib = _ports({}, ["GPON0/1", "GPON0/2"])
    for pon, onu, phase, rx in ((1, 1, 3, "-18.25(dBm)"), (1, 2, 6, ""), (2, 1, 3, "-27.80(dBm)")):
        sfx = f"{pon}.{onu}"
        mib[f"{g}.1.1.5.{sfx}"] = phase
        mib[f"{g}.1.1.7.{sfx}"] = f"cust-{pon}-{onu}"
        mib[f"{g}.4.1.5.{sfx}"] = f"VSOL0000000{pon}{onu}"
        mib[f"{g}.12.1.3.{sfx}"] = 1200 + onu
        if rx:
            mib[f"{g}.3.1.7.{sfx}"] = rx
            mib[f"{g}.3.1.6.{sfx}"] = "2.10(dBm)"
            mib[f"{g}.3.1.3.{sfx}"] = "41.5(C)"
            mib[f"{g}.3.1.4.{sfx}"] = "3.28(V)"
    ag = FakeAgent(mib)
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "V-SOL GPON"})
    onus = {o["key"]: o for o in res["onus"]}
    assert set(onus) == {"GPON0/1:1", "GPON0/1:2", "GPON0/2:1"}, set(onus)
    assert onus["GPON0/1:1"]["status"] == "ONLINE" and onus["GPON0/1:2"]["status"] == "OFFLINE"
    o = onus["GPON0/1:1"]
    assert o["rx"] == -18.25 and o["tx"] == 2.1 and o["temp"] == 41.5 and o["volt"] == 3.28
    assert o["dist"] == 1201 and o["desc"] == "cust-1-1" and o["sn"] == "VSOL000000011"
    assert onus["GPON0/1:2"]["rx"] is None
    ports = {r["port"]: r for r in res["rows"]}
    assert ports["GPON0/1"]["online"] == 1 and ports["GPON0/1"]["offline"] == 1 and ports["GPON0/2"]["online"] == 1


def test_hsgq_gpon_decodes_device_index_and_centi_units():
    h = "1.3.6.1.4.1.50224.3.12"
    mib = _ports({}, ["GPON0/1", "GPON0/2"])
    for pon, onu, run in ((1, 1, 1), (1, 2, 2), (2, 7, 1)):
        dev = (1 << 16) | (pon << 8) | onu
        mib[f"{h}.2.1.4.{dev}"] = run
        mib[f"{h}.2.1.15.{dev}"] = f"HSGQ0000{pon}{onu:04d}"
        mib[f"{h}.2.1.19.{dev}"] = 900 + onu
        mib[f"{h}.3.1.4.{dev}.1.1"] = -2210 - onu * 10        # centi-dBm, optical table indexed device.card.port
        mib[f"{h}.3.1.8.{dev}.1.1"] = 4325                    # centi-degC
        mib[f"{h}.3.1.7.{dev}.1.1"] = 330000                  # centi-mV
    ag = FakeAgent(mib)
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "HSGQ GPON"})
    onus = {o["key"]: o for o in res["onus"]}
    assert set(onus) == {"GPON0/1:1", "GPON0/1:2", "GPON0/2:7"}, set(onus)
    assert not any("worked out" in w for w in res["warnings"])      # decoded exactly, nothing inferred
    assert onus["GPON0/1:1"]["status"] == "ONLINE" and onus["GPON0/1:2"]["status"] == "OFFLINE"
    assert onus["GPON0/1:1"]["rx"] == -22.2 and onus["GPON0/2:7"]["rx"] == -22.8
    assert onus["GPON0/1:1"]["temp"] == 43.25 and onus["GPON0/1:1"]["volt"] == 3.3 and onus["GPON0/1:1"]["dist"] == 901


def test_hioso_epon_status_and_mac_from_mib_oids():
    t = "1.3.6.1.4.1.25355.3.2.6.3.2.1"
    mib = _ports({}, ["EPON0/1"])
    for onu, st in ((1, 1), (2, 2)):
        mib[f"{t}.39.1.1.{onu}"] = st
        mib[f"{t}.11.1.1.{onu}"] = f"00115500000{onu}"
        mib[f"{t}.37.1.1.{onu}"] = f"user{onu}"
    ag = FakeAgent(mib)
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "Hioso EPON"})
    onus = {o["onu"]: o for o in res["onus"]}
    assert onus[1]["status"] == "ONLINE" and onus[2]["status"] == "OFFLINE"
    assert onus[1]["mac"] == "00:11:55:00:00:01" and onus[2]["desc"] == "user2"


def test_catalogue_is_soft_when_the_olt_does_not_answer():
    ag = FakeAgent(_bdcom_mib())                       # ONUs are ifTable interfaces; no V-SOL tables exist
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "V-SOL EPON"})
    assert len(res["onus"]) == 3 and any("returned nothing" in w for w in res["warnings"])
    assert all(o["rx"] is None for o in res["onus"])   # nothing invented


def test_syrotech_brands_work_through_iftable_without_invented_values():
    for brand in ("Syrotech EPON", "Syrotech GPON"):
        res = olt.poll({"ip": "127.0.0.1", "port": FakeAgent(_bdcom_mib()).port, "brand": brand})
        assert len(res["onus"]) == 3 and all(o["rx"] is None and o["mac"] == "" for o in res["onus"])
    assert oidbook.preset_for("Syrotech GPON") == {} and oidbook.vendor_of("1.3.6.1.4.1.9999") is None


def test_user_settings_win_over_catalogue():
    mib = _bdcom_mib()
    mib["1.3.6.1.4.1.9999.1.101"] = -1900
    ag = FakeAgent(mib)
    info = {"ip": "127.0.0.1", "port": ag.port, "brand": "BDCOM GPON",
            "oids": {"rx": {"oid": "1.3.6.1.4.1.9999.1", "scale": 0.01}}}
    onu = {o["key"]: o for o in olt.poll(info)["onus"]}["EPON0/1:1"]
    assert onu["rx"] == -19.0


MIB_TEXT = """
SY-TEST-MIB DEFINITIONS ::= BEGIN
IMPORTS enterprises, OBJECT-TYPE, MODULE-IDENTITY FROM SNMPv2-SMI;
syTest MODULE-IDENTITY ::= { enterprises 50224 }
onuTable OBJECT-TYPE SYNTAX SEQUENCE OF OnuEntry MAX-ACCESS not-accessible STATUS current ::= { syTest 1 }
onuEntry OBJECT-TYPE SYNTAX OnuEntry MAX-ACCESS not-accessible STATUS current INDEX { onuPon, onuId } ::= { onuTable 1 }
onuPon OBJECT-TYPE SYNTAX INTEGER MAX-ACCESS not-accessible STATUS current ::= { onuEntry 1 }
onuId OBJECT-TYPE SYNTAX INTEGER MAX-ACCESS not-accessible STATUS current ::= { onuEntry 2 }
onuLinkStatus OBJECT-TYPE SYNTAX INTEGER { offline(0), online(1) } MAX-ACCESS read-only STATUS current ::= { onuEntry 3 }
onuRxPower OBJECT-TYPE SYNTAX INTEGER UNITS "centi-dBm" MAX-ACCESS read-only STATUS current ::= { onuEntry 4 }
onuRxPowerHighThreshold OBJECT-TYPE SYNTAX INTEGER MAX-ACCESS read-write STATUS current ::= { onuEntry 5 }
END
"""


def test_mib_scanner_suggests_columns_and_skips_thresholds():
    res = mibscan.scan([MIB_TEXT])
    assert res["vendor"] == "HSGQ" and res["unresolved"] == 0
    st = res["columns"]["status"][0]
    assert st["oid"] == "1.3.6.1.4.1.50224.1.1.3" and st["online"] == [1] and st["index"] == "suffix"
    rx = res["columns"]["rx"]
    assert rx[0]["oid"] == "1.3.6.1.4.1.50224.1.1.4" and rx[0]["scale"] == 0.01 and len(rx) == 1
    assert mibscan.suggest_preset(res)["status"]["online"] == [1]


def test_mib_scanner_reads_every_supplied_vendor_mib_if_present():
    base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "olt", "olt", "olt_vendor_mibs")
    p = os.path.join(base, "v-sol", "GPON-April-03-2025.my")
    if not os.path.exists(p):
        return
    res = mibscan.scan([open(p, encoding="utf-8", errors="replace").read()], family="gpon")
    assert res["vendor"] == "V-SOL" and res["columns"]["rx"][0]["oid"] == oidbook.PRESETS["V-SOL GPON"]["cols"]["rx"]["oid"]


def test_syrotech_style_onu_interface_names():
    from monitor import olt
    assert olt.match_onu_name("GPON01ONU3") == ("GPON0/1", 3)
    assert olt.match_onu_name("GPON0/12ONU40") == ("GPON0/12", 40)
    assert olt.match_onu_name("EPON0/1:3") == ("EPON0/1", 3)
    assert olt.match_onu_name("GPON0/1") is None
