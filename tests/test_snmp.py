import socket, threading, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from monitor import snmp
from monitor.snmp import _tlv, _int, _oid, _read, SEQ, OCTET, INTEGER, parse_oid, oid_str


def test_encoding_matches_reference_packet():
    c = snmp.SnmpClient("127.0.0.1", "public")
    c._rid = 0  # next request id == 1
    sent = []

    class S:  # capture instead of sending
        def send(self, m): sent.append(m); raise socket.timeout()
        def settimeout(self, t): pass
    c.sock, c.retries = S(), 0
    try:
        c.get("1.3.6.1.2.1.1.1.0")
    except snmp.SnmpTimeout:
        pass
    ref = bytes.fromhex("302602010104067075626c6963a019020101020100020100300e300c06082b060102010101000500")
    assert sent[0] == ref


def test_int_and_len_edge_cases():
    assert _int(128) == bytes.fromhex("02020080")
    assert _int(127) == bytes.fromhex("02017f")
    assert _int(0) == bytes.fromhex("020100")
    assert snmp._len(200) == bytes.fromhex("81c8")
    assert snmp._len(300) == bytes.fromhex("82012c")
    # multi-byte sub-identifiers
    assert _oid(parse_oid("1.3.6.1.4.1.17409.2.3")) == _tlv(6, bytes.fromhex("2b0601040181 88 01 0203".replace(" ", "")))


class FakeAgent(threading.Thread):
    """Tiny agent holding a sorted MIB; answers GET / GETNEXT / GETBULK (v2c)."""
    def __init__(self, mib):
        super().__init__(daemon=True)
        self.mib = sorted((parse_oid(k), v) for k, v in mib.items())
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.start()

    def _val(self, v):
        if isinstance(v, int):
            return _int(v)
        return _tlv(OCTET, v.encode())

    def run(self):
        while True:
            data, addr = self.sock.recvfrom(65535)
            try:
                _, body, _ = _read(data, 0)
                _, ver, o = _read(body, 0); _, comm, o = _read(body, o)
                ptag, pdu, _ = _read(body, o)
                _, rid, o = _read(pdu, 0)
                _, a, o = _read(pdu, o); _, b, o = _read(pdu, o)
                _, vbl, _ = _read(pdu, o)
                _, vb, _ = _read(vbl, 0); _, oidb, _ = _read(vb, 0)
                start = snmp._dec_oid(oidb)
                reps = int.from_bytes(b, "big") if ptag == 0xA5 else 1
                out = b""
                if ptag == 0xA0:
                    hit = [x for x in self.mib if x[0] == start]
                    out = _tlv(SEQ, _oid(start) + (self._val(hit[0][1]) if hit else b"\x80\x00"))
                else:
                    nxt = [x for x in self.mib if x[0] > start][:reps]
                    for k, v in nxt:
                        out += _tlv(SEQ, _oid(k) + self._val(v))
                    if not nxt:
                        out = _tlv(SEQ, _oid(start) + b"\x82\x00")
                resp = _tlv(0xA2, _tlv(INTEGER, rid) + _int(0) + _int(0) + _tlv(SEQ, out))
                self.sock.sendto(_tlv(SEQ, _int(1) + _tlv(OCTET, comm) + resp), addr)
            except Exception:
                pass


def test_walk_more_than_127_rows_and_prefix_boundary():
    mib = {f"1.3.6.1.2.1.2.2.1.2.{i}": f"GPON0/{i}" for i in range(1, 301)}
    mib["1.3.6.1.2.1.2.2.1.20.1"] = "not-in-subtree"   # string-prefix trap from the old code
    mib["1.3.6.1.2.1.2.2.1.3.1"] = 6
    ag = FakeAgent(mib)
    for ver in (1, 0):
        with snmp.SnmpClient("127.0.0.1", "public", port=ag.port, timeout=1, version=ver) as c:
            r = c.walk("1.3.6.1.2.1.2.2.1.2")
        assert len(r) == 300, (ver, len(r))
        assert all(k.startswith("1.3.6.1.2.1.2.2.1.2.") for k in r)
        assert r["1.3.6.1.2.1.2.2.1.2.299"] == "GPON0/299"


def test_get_and_timeout():
    ag = FakeAgent({"1.3.6.1.2.1.1.3.0": 123456, "1.3.6.1.2.1.1.5.0": "OLT-1"})
    with snmp.SnmpClient("127.0.0.1", "public", port=ag.port, timeout=1) as c:
        r = c.get("1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0")
    assert r["1.3.6.1.2.1.1.3.0"] == 123456
    dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); dead.bind(("127.0.0.1", 0))
    try:
        with snmp.SnmpClient("127.0.0.1", "public", port=dead.getsockname()[1], timeout=0.3, retries=0) as c:
            c.get("1.3.6.1.2.1.1.3.0")
        assert False, "should time out"
    except snmp.SnmpTimeout:
        pass


def _bdcom_mib():
    """BDCOM EPON-like agent: PON ports + ONUs as interfaces, per-ifIndex Rx / MAC / distance."""
    mib = {"1.3.6.1.2.1.1.3.0": 360000, "1.3.6.1.2.1.1.5.0": "BDCOM-OLT"}
    mib["1.3.6.1.2.1.2.2.1.2.1"] = "GigaEthernet0/1"
    mib["1.3.6.1.2.1.2.2.1.8.1"] = 1
    idx = 10
    for pon, down in (("EPON0/1", False), ("EPON0/2", True)):
        mib[f"1.3.6.1.2.1.2.2.1.2.{idx}"] = pon
        mib[f"1.3.6.1.2.1.2.2.1.8.{idx}"] = 2 if down else 1
        idx += 1
    for n in range(1, 4):
        i = 100 + n
        mib[f"1.3.6.1.2.1.2.2.1.2.{i}"] = f"EPON0/1:{n}"
        mib[f"1.3.6.1.2.1.2.2.1.8.{i}"] = 1 if n != 3 else 2
        mib[f"1.3.6.1.4.1.3320.101.10.5.1.5.{i}"] = -215 - n * 10 if n != 3 else 0   # 0.1 dBm
        mib[f"1.3.6.1.4.1.3320.101.10.5.1.6.{i}"] = 25 + n                           # opModuleTxPower (0.1 dB)
        mib[f"1.3.6.1.4.1.3320.101.10.1.1.3.{i}"] = f"\x00\x1e\x5a\x00\x00{chr(n)}"     # raw 6-byte MAC
        mib[f"1.3.6.1.4.1.3320.101.10.1.1.26.{i}"] = 1 if n != 3 else 2              # onuStatus registered(1)
        mib[f"1.3.6.1.4.1.3320.101.10.1.1.27.{i}"] = 800 + n
        mib[f"1.3.6.1.4.1.3320.152.1.1.3.{i}.100.{n}.0.{n}"] = f"\x00\x1e\x5a\xaa\xbb{chr(0x20 + n)}"
        mib[f"1.3.6.1.4.1.3320.152.2.1.3.1.{i}"] = f"\x00\x1e\x5a\xcc\xdd{chr(0x30 + n)}"
    return mib


def test_bdcom_epon_onu_discovery():
    from monitor import olt
    ag = FakeAgent(_bdcom_mib())
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "BDCOM EPON", "community": "public"})
    ports = {r["port"]: r for r in res["rows"]}
    assert ports["EPON0/1"]["total"] == 3 and ports["EPON0/1"]["online"] == 2 and ports["EPON0/1"]["offline"] == 1
    assert ports["EPON0/2"]["status"] == "DOWN" and "GigaEthernet0/1" not in ports
    onus = {o["key"]: o for o in res["onus"]}
    assert set(onus) == {"EPON0/1:1", "EPON0/1:2", "EPON0/1:3"}
    assert onus["EPON0/1:1"]["rx"] == -22.5 and onus["EPON0/1:2"]["rx"] == -23.5
    assert onus["EPON0/1:3"]["rx"] is None and onus["EPON0/1:3"]["status"] == "OFFLINE"
    assert onus["EPON0/1:1"]["status"] == "ONLINE" and onus["EPON0/1:2"]["status"] == "ONLINE"
    assert onus["EPON0/1:1"]["tx"] == 2.6 and onus["EPON0/1:3"]["tx"] == 2.8
    assert onus["EPON0/1:1"]["mac"] == "00:1E:5A:00:00:01"
    assert onus["EPON0/1:2"]["dist"] == 802
    assert "00:1E:5A:AA:BB:21" in onus["EPON0/1:1"]["user_macs"]   # fdbReadByPortTable
    assert "00:1E:5A:CC:DD:31" in onus["EPON0/1:1"]["user_macs"]   # userFdbTable


def test_custom_oid_override_and_value_parsing():
    from monitor import olt
    mib = _bdcom_mib()
    for n in range(1, 4):
        mib[f"1.3.6.1.4.1.9999.1.{100 + n}"] = 4150 + n          # temperature in 0.01 C
        mib[f"1.3.6.1.4.1.9999.2.{100 + n}"] = 3300              # voltage in mV
    ag = FakeAgent(mib)
    info = {"ip": "127.0.0.1", "port": ag.port, "brand": "Hioso EPON",
            "oids": {"temp": {"oid": "1.3.6.1.4.1.9999.1", "scale": 0.01}, "volt": {"oid": "1.3.6.1.4.1.9999.2", "scale": 0.001},
                     "rx": {"oid": "1.3.6.1.4.1.3320.101.10.5.1.5", "scale": 0.1}}}
    onu = {o["key"]: o for o in olt.poll(info)["onus"]}["EPON0/1:1"]
    assert onu["temp"] == 41.51 and onu["volt"] == 3.3 and onu["rx"] == -22.5
    assert olt.parse_power(-2150) == -21.5 and olt.parse_power(-21.5) == -21.5 and olt.parse_power(65535) is None
    assert olt.rx_level(-20) == "good" and olt.rx_level(-26) == "warn" and olt.rx_level(-30) == "bad"
    assert olt.norm_mac("001e.5a00.0001") == "00:1E:5A:00:00:01" and olt.norm_mac("junk") == ""


def test_no_guessed_oids_and_autodetect_finds_real_columns():
    from monitor import olt
    mib = _bdcom_mib()
    mib["1.3.6.1.2.1.1.2.0"] = "1.3.6.1.4.1.3320.1.5"
    ag = FakeAgent(mib)
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "Hioso EPON"})
    assert all(o["rx"] is None and o["mac"] == "" for o in res["onus"])          # nothing invented
    found = olt.autodetect({"ip": "127.0.0.1", "port": ag.port, "brand": "BDCOM EPON"})
    by = {c["oid"]: c for c in found["columns"]}
    assert by["1.3.6.1.4.1.3320.101.10.1.1.3"]["suggest"] == "mac"
    assert by["1.3.6.1.4.1.3320.101.10.5.1.5"]["suggest"] == "rx"
    assert by["1.3.6.1.4.1.3320.101.10.1.1.27"]["kind"] == "number"


def test_natural_port_order():
    from monitor import olt
    assert sorted(["EPON0/10", "EPON0/2", "EPON0/1"], key=olt.nat) == ["EPON0/1", "EPON0/2", "EPON0/10"]


def test_cdata_uses_onu_interfaces_and_maps_pon_by_number():
    from monitor import olt
    # (a) OLT lists ONUs in the interface table -> same reliable path as the other brands
    ag = FakeAgent(_bdcom_mib())
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "C-Data EPON"})
    assert len(res["onus"]) == 3 and {o["status"] for o in res["onus"]} == {"ONLINE", "OFFLINE"}
    # (b) vendor table only: the PON index is matched by port NUMBER, not by ifIndex
    mib = {"1.3.6.1.2.1.1.3.0": 100, "1.3.6.1.2.1.1.5.0": "CDATA"}
    for ifidx, name in ((501, "pon 0/1"), (502, "pon 0/2")):
        mib[f"1.3.6.1.2.1.2.2.1.2.{ifidx}"] = name
        mib[f"1.3.6.1.2.1.2.2.1.8.{ifidx}"] = 1
    mib["1.3.6.1.4.1.17409.2.3.4.1.1.8.2.7"] = 1      # pon 2, onu 7 online
    mib["1.3.6.1.4.1.17409.2.3.4.1.1.8.1.3"] = 2      # pon 1, onu 3 offline
    ag2 = FakeAgent(mib)
    res = olt.poll({"ip": "127.0.0.1", "port": ag2.port, "brand": "C-Data EPON"})
    by = {o["key"]: o for o in res["onus"]}
    assert by["pon 0/2:7"]["status"] == "ONLINE" and by["pon 0/1:3"]["status"] == "OFFLINE"


def _cdata_suffix_mib():
    """C-Data-like OLT whose ONUs are NOT interfaces: tables indexed pon.onu with arbitrary column numbers."""
    mib = {"1.3.6.1.2.1.1.3.0": 100, "1.3.6.1.2.1.1.5.0": "CDATA-OLT", "1.3.6.1.2.1.1.2.0": "1.3.6.1.4.1.17409.1.3"}
    for ifidx, name in ((501, "pon 0/1"), (502, "pon 0/2")):
        mib[f"1.3.6.1.2.1.2.2.1.2.{ifidx}"] = name
        mib[f"1.3.6.1.2.1.2.2.1.8.{ifidx}"] = 1
    for pon in (1, 2):
        for onu in range(1, 6):
            k = f"{pon}.{onu}"
            mib[f"1.3.6.1.4.1.17409.2.9.1.1.4.{k}"] = 0 if (pon, onu) == (2, 5) else 1                 # status: 0 = offline here
            mib[f"1.3.6.1.4.1.17409.2.9.1.1.6.{k}"] = f"\x00\x1e\x5a\x00{chr(pon)}{chr(onu)}"          # MAC
            mib[f"1.3.6.1.4.1.17409.2.9.1.1.9.{k}"] = -2100 - onu * 10                                 # Rx 0.1 dBm
    return mib


def test_cdata_suffix_table_autodetect_then_poll():
    from monitor import olt
    ag = FakeAgent(_cdata_suffix_mib())
    base = {"ip": "127.0.0.1", "port": ag.port, "brand": "C-Data EPON"}
    found = olt.autodetect(base)
    assert found["mode"] == "suffix"
    by = {c["oid"]: c for c in found["columns"]}
    st = by["1.3.6.1.4.1.17409.2.9.1.1.4"]
    assert st["kind"] == "status" and st["counts"] == {1: 9, 0: 1} and st["online_guess"] == [1]
    assert by["1.3.6.1.4.1.17409.2.9.1.1.6"]["suggest"] == "mac" and by["1.3.6.1.4.1.17409.2.9.1.1.9"]["suggest"] == "rx"
    oids = {"status": {"oid": st["oid"], "index": "suffix", "online": [1]},
            "mac": {"oid": "1.3.6.1.4.1.17409.2.9.1.1.6", "index": "suffix"},
            "rx": {"oid": "1.3.6.1.4.1.17409.2.9.1.1.9", "index": "suffix"}}
    res = olt.poll({**base, "oids": oids})
    onus = {o["key"]: o for o in res["onus"]}
    assert len(onus) == 10 and onus["pon 0/2:5"]["status"] == "OFFLINE" and onus["pon 0/1:3"]["status"] == "ONLINE"
    assert onus["pon 0/1:3"]["rx"] == -21.3 and onus["pon 0/1:3"]["mac"] == "00:1E:5A:00:01:03"
    ports = {r["port"]: r for r in res["rows"]}
    assert ports["pon 0/2"]["offline"] == 1 and ports["pon 0/2"]["online"] == 4


def test_encoded_onu_number_is_split_into_real_pon_ports():
    """EasyPath-style table: ONU index is ONE big number (PON bits + ONU bits), not pon.onu."""
    from monitor import olt
    mib = {"1.3.6.1.2.1.1.3.0": 100, "1.3.6.1.2.1.1.5.0": "EASYPATH", "1.3.6.1.2.1.1.2.0": "1.3.6.1.4.1.17409.1.3"}
    for n in range(1, 5):
        mib[f"1.3.6.1.2.1.2.2.1.2.{500 + n}"] = f"pon0/0/{n}"
        mib[f"1.3.6.1.2.1.2.2.1.8.{500 + n}"] = 1
    base = 0x1000700
    for pon in range(4):
        for onu in range(1, 4):
            idx = base + pon * 0x100 + onu
            mib[f"1.3.6.1.4.1.17409.2.3.4.1.1.8.{idx}"] = 2 if (pon, onu) == (3, 3) else 1     # built-in C-Data status col
            mib[f"1.3.6.1.4.1.17409.2.3.4.1.1.4.{idx}"] = f"\x00\x1e\x5a{chr(pon)}\x00{chr(onu)}"
            mib[f"1.3.6.1.4.1.17409.2.3.4.1.1.12.{idx}"] = -2000 - onu * 10
    ag = FakeAgent(mib)
    base_info = {"ip": "127.0.0.1", "port": ag.port, "brand": "C-Data EPON"}
    res = olt.poll(base_info)                          # built-in table only
    onus = {o["key"]: o for o in res["onus"]}
    assert len(onus) == 12 and set(o["port"] for o in res["onus"]) == {"pon0/0/1", "pon0/0/2", "pon0/0/3", "pon0/0/4"}
    assert onus["pon0/0/4:3"]["status"] == "OFFLINE" and onus["pon0/0/1:1"]["status"] == "ONLINE"
    assert all(r["total"] == 3 for r in res["rows"]) and res["warnings"]
    found = olt.autodetect(base_info)
    by = {c["oid"]: c for c in found["columns"]}
    assert found["mode"] == "suffix"
    assert by["1.3.6.1.4.1.17409.2.3.4.1.1.8"]["suggest"] == "status"
    assert by["1.3.6.1.4.1.17409.2.3.4.1.1.4"]["suggest"] == "mac" and by["1.3.6.1.4.1.17409.2.3.4.1.1.12"]["suggest"] == "rx"
    oids = {"status": {"oid": "1.3.6.1.4.1.17409.2.3.4.1.1.8", "index": "suffix", "online": [1]},
            "mac": {"oid": "1.3.6.1.4.1.17409.2.3.4.1.1.4", "index": "suffix"},
            "rx": {"oid": "1.3.6.1.4.1.17409.2.3.4.1.1.12", "index": "suffix"}}
    onus = {o["key"]: o for o in olt.poll({**base_info, "oids": oids})["onus"]}
    assert onus["pon0/0/2:2"]["mac"] == "00:1E:5A:01:00:02" and onus["pon0/0/2:2"]["rx"] == -20.2


def _cdata_vendor_mib(gpon):
    """Real C-Data layout from the vendor sheet: info table by device index, optical table by dev.card.port."""
    mib = {"1.3.6.1.2.1.1.3.0": 100, "1.3.6.1.2.1.1.5.0": "CDATA"}
    for ifidx, n in ((1, "PON 1"), (2, "PON 2")):
        mib[f"1.3.6.1.2.1.2.2.1.2.{ifidx}"] = n
        mib[f"1.3.6.1.2.1.2.2.1.8.{ifidx}"] = 1
    info = "1.3.6.1.4.1.17409.2.8.4.1.1" if gpon else "1.3.6.1.4.1.17409.2.3.4.1.1"
    opt = "1.3.6.1.4.1.17409.2.8.4.4.1" if gpon else "1.3.6.1.4.1.17409.2.3.4.2.1"
    st, dist = (7, 9) if gpon else (8, 15)
    for pon, onu, up in ((1, 1, 1), (1, 2, 2), (2, 1, 1)):
        idx = (pon << 8) | onu
        mib[f"{info}.2.{idx}"] = f"cust-{pon}-{onu}"
        mib[f"{info}.{st}.{idx}"] = up
        mib[f"{info}.{dist}.{idx}"] = 500 * pon + onu
        if gpon:
            mib[f"{info}.3.{idx}"] = "CDTC\x1a\x2b\x3c" + chr(0x40 + onu)
        else:
            mib[f"{info}.7.{idx}"] = f"\x00\x1e\x5a\x00{chr(pon)}{chr(onu)}"
        if up == 1:
            mib[f"{opt}.4.{idx}.0.0"] = -2130 - onu * 10          # centi-dBm
            mib[f"{opt}.5.{idx}.0.0"] = 230
            mib[f"{opt}.7.{idx}.0.0"] = 330000                  # centi-mV
            mib[f"{opt}.8.{idx}.0.0"] = 4350                    # centi-degC
    return mib


def test_cdata_epon_vendor_oids_give_mac_power_temp_volt():
    from monitor import olt
    ag = FakeAgent(_cdata_vendor_mib(False))
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "C-Data EPON"})
    by = {o["key"]: o for o in res["onus"]}
    assert len(by) == 3
    o = by["PON 1:1"]
    assert o["status"] == "ONLINE" and o["mac"] == "00:1E:5A:00:01:01"
    assert o["rx"] == -21.4 and o["tx"] == 2.3 and o["temp"] == 43.5 and o["volt"] == 3.3 and o["dist"] == 501
    assert o["desc"] == "cust-1-1"
    off = by["PON 1:2"]
    assert off["status"] == "OFFLINE" and off["rx"] is None and off["mac"] == "00:1E:5A:00:01:02"


def test_cdata_gpon_vendor_oids_give_serial_and_power():
    from monitor import olt
    ag = FakeAgent(_cdata_vendor_mib(True))
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "C-Data GPON"})
    by = {o["key"]: o for o in res["onus"]}
    o = by["PON 2:1"]
    assert o["status"] == "ONLINE" and o["sn"] == "CDTC1A2B3C41" and o["mac"] == ""
    assert o["rx"] == -21.4 and o["volt"] == 3.3 and o["temp"] == 43.5


def test_unit_helpers():
    from monitor import olt
    assert olt.volt_volts(3300) == 3.3 and olt.volt_volts(33000) == 3.3 and olt.volt_volts(3.3) == 3.3 and olt.volt_volts(0) is None
    assert olt.temp_celsius(4350) == 43.5 and olt.temp_celsius(45) == 45 and olt.temp_celsius(450) == 45
    assert olt.parse_power(-2130, 0.01) == -21.3 and olt.parse_power(0, 0.01) is None


def test_cdata_vendor_index_decoded_exactly_from_mib_layout():
    from monitor import olt
    ports = {str(i): {"port": f"EPON0/{i}", "oper": "UP"} for i in (1, 2, 3, 4)}
    sufs = {str((1 << 24) | (1 << 16) | (p << 8) | n): 1 for p, n in ((1, 1), (1, 2), (2, 1), (4, 17))}
    out = olt.locate_onus(sufs, ports, mib=True)
    got = sorted((v[0], v[1], v[2]) for v in out.values())
    assert got == [("EPON0/1", 1, False), ("EPON0/1", 2, False), ("EPON0/2", 1, False), ("EPON0/4", 17, False)]
    assert olt.mib_decode(100) is None and olt.mib_decode(1 << 24) is None and olt.mib_decode(0x101) == (1, 1)


def test_cdata_onus_as_interfaces_still_get_learned_user_macs():
    from monitor import olt
    mib = {"1.3.6.1.2.1.1.3.0": 100, "1.3.6.1.2.1.1.5.0": "X"}
    mib["1.3.6.1.2.1.2.2.1.2.1"] = "pon0/0/1"; mib["1.3.6.1.2.1.2.2.1.8.1"] = 1
    for n, ifx in ((1, 701), (2, 702)):
        mib[f"1.3.6.1.2.1.2.2.1.2.{ifx}"] = f"pon0/0/1:{n}"; mib[f"1.3.6.1.2.1.2.2.1.8.{ifx}"] = 1
    mib["1.3.6.1.4.1.34592.1.3.100.12.2.1.1.3.701.1"] = "\x1a\x3a\x35\x11\x22\x33"
    ag = FakeAgent(mib)
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "C-Data EPON"})
    by = {o["key"]: o for o in res["onus"]}
    assert by["pon0/0/1:1"]["user_macs"] == ["1A:3A:35:11:22:33"] and by["pon0/0/1:2"]["user_macs"] == []


def test_syrotech_gpon_iftable_naming():
    from monitor import olt
    mib = {"1.3.6.1.2.1.1.3.0": 100, "1.3.6.1.2.1.1.5.0": "syro"}
    names = {1: "GPON0/1", 2: "GPON0/2", 3: "GPON01ONU1", 4: "GPON01ONU2", 5: "GPON02ONU1", 6: "GigaEthernet0/1"}
    oper = {1: 1, 2: 1, 3: 1, 4: 2, 5: 1, 6: 1}
    for i, n in names.items():
        mib[f"1.3.6.1.2.1.2.2.1.2.{i}"] = n
        mib[f"1.3.6.1.2.1.2.2.1.8.{i}"] = oper[i]
    ag = FakeAgent(mib)
    res = olt.poll({"ip": "127.0.0.1", "port": ag.port, "brand": "Syrotech GPON", "community": "public"})
    ports = {r["port"]: r for r in res["rows"]}
    assert set(ports) == {"GPON0/1", "GPON0/2"}
    assert ports["GPON0/1"]["total"] == 2 and ports["GPON0/1"]["online"] == 1 and ports["GPON0/2"]["total"] == 1
