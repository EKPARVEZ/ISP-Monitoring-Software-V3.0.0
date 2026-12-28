#!/usr/bin/env python3
"""Read vendor MIB file(s) and print the ONU columns (status, Rx/Tx power, temperature, voltage, MAC, serial, distance).

  python tools/mib2oid.py SYROTECH-OLT.mib                    # table of suggestions
  python tools/mib2oid.py --brand "Syrotech GPON" a.mib b.mib # prefer GPON columns when one MIB covers EPON and GPON
  python tools/mib2oid.py --json a.mib > found.json           # machine readable
  python tools/mib2oid.py --python a.mib                      # a ready-to-paste entry for monitor/oidbook.py

If the MIB imports another one (for example NMS-SMI), pass both files. OIDs come from the MIB document: check one ONU on
the real OLT after you use them.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from monitor import mibscan  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--brand", default="", help='e.g. "Syrotech GPON" (decides EPON/GPON preference)')
    ap.add_argument("--top", type=int, default=3, help="candidates shown per field (default 3)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--python", action="store_true", help="print a PRESETS entry for monitor/oidbook.py")
    a = ap.parse_args()
    texts = []
    for f in a.files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            texts.append(fh.read())
    low = a.brand.lower()
    fam = "epon" if "epon" in low else "gpon" if "gpon" in low else ""
    res = mibscan.scan(texts, limit=max(a.top, 1), family=fam)
    if a.json:
        print(json.dumps(res, indent=2))
        return
    if a.python:
        cols = mibscan.suggest_preset(res)
        print(f'    "{a.brand or "NEW BRAND"}": {{"source": "{os.path.basename(a.files[0])}", "vendor": "{res["vendor"] or ""}", "cols": {{')
        for k, v in cols.items():
            print(f'        "{k}": _c("{v["oid"]}", {v["scale"]!r}, "{v["index"]}", {v["online"]!r}),')
        print("    }},")
        return
    print(f"{res['objects']} objects, vendor: {res['vendor'] or 'unknown'} (enterprise {res['enterprise']}), "
          f"{res['unresolved']} unresolved")
    for kind, cands in res["columns"].items():
        for i, c in enumerate(cands[:a.top]):
            extra = f" online={c['online']}" if c.get("online") else ""
            unit = f" [{c['units']}]" if c["units"] else ""
            print(f"{kind if i == 0 else '':7} {c['oid']:46} {c['name']}{unit} index={c['index']}{extra}")


if __name__ == "__main__":
    main()
