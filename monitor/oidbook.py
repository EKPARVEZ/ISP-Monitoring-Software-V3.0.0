"""Vendor OID catalogue (built from the vendor MIB files shipped with the project, folder olt/).

Every entry has the same shape as a per-OLT "Custom OIDs" setting, so it can be merged straight into the poller:

    {"oid": "1.3.6....", "scale": None | float, "index": "ifindex" | "suffix" | "first", "online": [codes]}

index
  ifindex  last OID number is the ONU's ifIndex (BDCOM style: ONUs are interfaces EPON0/1:3)
  suffix   whole index after the column OID, e.g. "1.3" = pon 1, onu 3  (or one encoded ONU number)
  first    first index number only - used for optical tables indexed deviceIndex.card.port

scale None = auto-detect the unit (power, temperature and voltage readers know the usual units).

IMPORTANT: these OIDs come from the vendor MIB documents. They were not read from a live OLT of every model/firmware, so
the poller treats them as defaults: if the status column answers nothing, it falls back to the ifTable method and shows a
warning. Anything entered on the OLT page (Custom OIDs / Auto-detect) always wins over this catalogue.

Syrotech: no Syrotech MIB was in the supplied MIB folder, so there are no built-in Syrotech OIDs yet. Use
`python tools/mib2oid.py <syrotech.mib>` or the "Scan MIB" box on the OLT page to build them from the real MIB.
"""

# enterprise number -> vendor (taken from the MODULE-IDENTITY of each MIB)
ENTERPRISES = {
    "3320": "BDCOM",
    "17409": "C-Data",
    "25355": "Hioso",
    "37950": "V-SOL",
    "50224": "HSGQ",
}
ENT_PREFIX = "1.3.6.1.4.1."


def vendor_of(sys_object_id):
    """'1.3.6.1.4.1.37950.1.1.5' -> 'V-SOL' (None when unknown)."""
    s = str(sys_object_id or "").strip().strip(".")
    if not s.startswith(ENT_PREFIX):
        return None
    return ENTERPRISES.get(s[len(ENT_PREFIX):].split(".")[0])


def _c(oid, scale=None, index="suffix", online=None):
    d = {"oid": oid, "scale": scale, "index": index, "online": list(online or [])}
    return d


_VSOL_EPON = "1.3.6.1.4.1.37950.1.1.5.12"
_VSOL_GPON = "1.3.6.1.4.1.37950.1.1.6.1.1"
_HSGQ_EPON = "1.3.6.1.4.1.50224.3.3"
_HSGQ_GPON = "1.3.6.1.4.1.50224.3.12"
_HIOSO = "1.3.6.1.4.1.25355.3.2.6.3.2.1"
_BDCOM_EPON = "1.3.6.1.4.1.3320.101.10"
_BDCOM_OPT = "1.3.6.1.4.1.3320.9.183.1.1"
_BDCOM_GPON_STATUS = "1.3.6.1.4.1.3320.10.3.3.1.4"
_BDCOM_GPON = "1.3.6.1.4.1.3320.10.3"

PRESETS = {
    # V-SOL EPON_20250314.my : onuAuthInfo2Table (index pon.onu) + onuOpmDiagTable (index pon.onu, values are text)
    "V-SOL EPON": {
        "source": "v-sol/EPON_20250314.my", "vendor": "V-SOL",
        "cols": {
            "status": _c(f"{_VSOL_EPON}.1.25.1.4", online=[1]),     # lineStatus2: offline(0) online(1)
            "mac": _c(f"{_VSOL_EPON}.1.25.1.5"),                    # onuMacAddr2
            "desc": _c(f"{_VSOL_EPON}.1.25.1.9"),                   # onuAuthInfoDescription2
            "dist": _c(f"{_VSOL_EPON}.1.25.1.17", 1),               # onuAuthInfoDistance2
            "temp": _c(f"{_VSOL_EPON}.2.1.13.1.3"),                 # onuOpmDiagTemperatue
            "volt": _c(f"{_VSOL_EPON}.2.1.13.1.4"),                 # onuOpmDiagVoltage
            "tx": _c(f"{_VSOL_EPON}.2.1.13.1.6"),                   # onuOpmDiagTxPower
            "rx": _c(f"{_VSOL_EPON}.2.1.13.1.7"),                   # onuOpmDiagRxPower
        }},
    # V-SOL GPON-April-03-2025.my / 1-PORT-GPON-March-13-2025.my : index pon.onu
    "V-SOL GPON": {
        "source": "v-sol/GPON-April-03-2025.my", "vendor": "V-SOL",
        "cols": {
            "status": _c(f"{_VSOL_GPON}.1.1.5", online=[3]),        # gOnuStaInfoPhaseSta: working(3)
            "desc": _c(f"{_VSOL_GPON}.1.1.7"),                      # gOnuStaInfoDesc
            "sn": _c(f"{_VSOL_GPON}.4.1.5"),                        # gOnuDetailInfoSn
            "dist": _c(f"{_VSOL_GPON}.12.1.3", 1),                  # gOnuRttDistance
            "temp": _c(f"{_VSOL_GPON}.3.1.3"),                      # gOnuOpticalInfoTemp
            "volt": _c(f"{_VSOL_GPON}.3.1.4"),                      # gOnuOpticalInfoVolt
            "tx": _c(f"{_VSOL_GPON}.3.1.6"),                        # gOnuOpticalInfoTxPwr
            "rx": _c(f"{_VSOL_GPON}.3.1.7"),                        # gOnuOpticalInfoRxPwr
        }},
    # HSGQ-OLT-MIB (NSCRTV layout): ONU index is one encoded number, optical table is deviceIndex.card.port
    "HSGQ EPON": {
        "source": "HSGQ/HSGQ-OLT-MIB_20260714(English).mib", "vendor": "HSGQ",
        "cols": {
            "status": _c(f"{_HSGQ_EPON}.2.1.8", online=[1]),        # onuOperationStatus: up(1) down(2) testing(3)
            "mac": _c(f"{_HSGQ_EPON}.2.1.7"),                       # onuMacAddress
            "desc": _c(f"{_HSGQ_EPON}.2.1.2"),                      # onuName
            "sn": _c(f"{_HSGQ_EPON}.2.1.28"),                       # onuSn
            "dist": _c(f"{_HSGQ_EPON}.2.1.15", 1),                  # onuTestDistance (m)
            "rx": _c(f"{_HSGQ_EPON}.3.1.4", 0.01, "first"),         # centi-dBm
            "tx": _c(f"{_HSGQ_EPON}.3.1.5", 0.01, "first"),         # centi-dBm
            "volt": _c(f"{_HSGQ_EPON}.3.1.7", None, "first"),       # centi-mV (unit auto-checked)
            "temp": _c(f"{_HSGQ_EPON}.3.1.8", 0.01, "first"),       # centi-degree
        }},
    "HSGQ GPON": {
        "source": "HSGQ/HSGQ-OLT-MIB_20260714(English).mib", "vendor": "HSGQ",
        "cols": {
            "status": _c(f"{_HSGQ_GPON}.2.1.4", online=[1]),        # gpononuRunState: Initial(0) Online(1) Offline(2)
            "desc": _c(f"{_HSGQ_GPON}.2.1.2"),                      # gpononuName
            "sn": _c(f"{_HSGQ_GPON}.2.1.15"),                       # gpononuSerialNumber
            "dist": _c(f"{_HSGQ_GPON}.2.1.19", 1),                  # gpononuDistance (m)
            "rx": _c(f"{_HSGQ_GPON}.3.1.4", 0.01, "first"),
            "tx": _c(f"{_HSGQ_GPON}.3.1.5", 0.01, "first"),
            "volt": _c(f"{_HSGQ_GPON}.3.1.7", None, "first"),
            "temp": _c(f"{_HSGQ_GPON}.3.1.8", 0.01, "first"),
        }},
    # HIOSO-MIB / HAISHUO-TK3723-MIB (same tree, enterprise 25355): ucCfgONUTable, index slot.pon.onu.
    # These MIBs have no ONU optical-power table - Rx/Tx need the OLT's own "Auto-detect" if the firmware has one.
    "Hioso EPON": {
        "source": "Data Link/HIOSO-MIB.mib, HAISHUO-TK3723-MIB_new.mib", "vendor": "Hioso",
        "cols": {
            "status": _c(f"{_HIOSO}.39", online=[1]),               # ucCfgONULinkStatus: notexist(0) online(1) offline(2) poweroff(3)
            "mac": _c(f"{_HIOSO}.11"),                              # ucCfgONUPhysicalID (12 hex characters)
            "desc": _c(f"{_HIOSO}.37"),                             # ucCfgONUName
            "sn": _c(f"{_HIOSO}.36"),                               # ucCfgONUSN
        }},
    # NMS-EPON-ONU.MIB / NMS-OPTICAL-PORT-MIB.mib (BDCOM EPON): ONUs are interfaces, columns indexed by llidIfIndex
    # (the ONU's ifIndex). opModuleRxPower / opModuleTxPower are in 0.1 dB; ONU status registered(1) = online.
    "BDCOM EPON": {
        "source": "NMS-EPON-ONU.MIB, NMS-OPTICAL-PORT-MIB.mib, NMS-EPON-OLT-PON.mib", "vendor": "BDCOM",
        "cols": {
            "status": _c(f"{_BDCOM_EPON}.1.1.26", index="ifindex", online=[1]),  # onuStatus: registered(1)
            "mac": _c(f"{_BDCOM_EPON}.1.1.3", index="ifindex"),                  # onuID = ONU MAC address
            "rx": _c(f"{_BDCOM_EPON}.5.1.5", 0.1, "ifindex"),                    # opModuleRxPower (0.1 dB)
            "tx": _c(f"{_BDCOM_EPON}.5.1.6", 0.1, "ifindex"),                    # opModuleTxPower (0.1 dB)
            "dist": _c(f"{_BDCOM_EPON}.1.1.27", 1, "ifindex"),                   # onuDistance (m)
            "temp": _c(f"{_BDCOM_OPT}.13", 1 / 256, "ifindex"),                  # opIfTemperature (1/256 C)
            "volt": _c(f"{_BDCOM_OPT}.14", None, "ifindex"),                     # opIfVolt (100 uV, auto-scaled)
        }},
    # NMS-GPON-MIB.mib (BDCOM GPON): same ifIndex layout, status from gponOnuStatusOnuStatus (registered(1) = online).
    "BDCOM GPON": {
        "source": "NMS-GPON-MIB.mib", "vendor": "BDCOM",
        "cols": {
            "status": _c(_BDCOM_GPON_STATUS, index="ifindex", online=[1]),         # gponOnuStatusOnuStatus (index diID = ifIndex)
            "sn": _c(f"{_BDCOM_GPON}.1.1.4", index="ifindex"),      # onuSerialNum
            "mac": _c(f"{_BDCOM_GPON}.1.1.28", index="ifindex"),    # onuInfoOonuMacAddress
            "dist": _c(f"{_BDCOM_GPON}.1.1.33", 1, "ifindex"),      # onuDistance
            "rx": _c(f"{_BDCOM_GPON}.4.1.2", 0.01, "ifindex"),      # gponOnuOpticalPowerRxPower (centi-dBm)
            "tx": _c(f"{_BDCOM_GPON}.4.1.3", 0.01, "ifindex"),      # gponOnuOpticalPowerTxPower (centi-dBm)
        }},
}
PRESETS["Hioso GPON"] = {"source": "(no ONU table in the supplied Hioso MIB)", "vendor": "Hioso", "cols": {}}
# aliases that share a preset
PRESETS["Haishuo EPON"] = PRESETS["Hioso EPON"]


def preset_for(brand):
    """Copy of the catalogue columns for a brand ({} when there is none)."""
    p = PRESETS.get(brand) or {}
    return {k: dict(v, online=list(v.get("online") or [])) for k, v in (p.get("cols") or {}).items()}


def catalogue():
    """For the UI / API: what is built in per brand."""
    return {b: {"source": p["source"], "columns": sorted(p["cols"])} for b, p in PRESETS.items()}
