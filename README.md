# ISP Monitor Pro 3.1

Monitoring console for ISPs: MikroTik PPPoE sessions, interface traffic and optics, OLT PON ports (SNMP),
host availability, customer torch, and Telegram alerts.

## Quick start

```bash
python3 -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py                                          # http://SERVER-IP:5000
```

First login: `admin` / `admin123`. You are forced to choose a new password immediately.
Production: `python app.py` uses **waitress** automatically. Run **one process only** (state lives in memory; do not use several gunicorn workers).

Environment variables: `ISPMON_HOST`, `ISPMON_PORT`, `ISPMON_TRUST_PROXY=1` (behind nginx), `ISPMON_COOKIE_SECURE=1` (HTTPS), `ISPMON_CONFIG`, `ISPMON_DB`.

### Run as a service (systemd)
```ini
[Unit]
Description=ISP Monitor Pro
After=network-online.target
[Service]
WorkingDirectory=/opt/isp_monitor_pro
ExecStart=/opt/isp_monitor_pro/venv/bin/python app.py
Restart=always
User=ispmon
[Install]
WantedBy=multi-user.target
```
ICMP ping needs either root or `sysctl -w net.ipv4.ping_group_range="0 2147483647"`; without it the app falls back to the system `ping` command, and hosts can also use TCP checks.

## MikroTik setup
`/ip service enable api` (8728) or `api-ssl` (8729). Create a dedicated user whose group has `api, read` (plus `test, write` for torch and disconnect), and restrict it to this server's address.

## Roles
Viewer: read only. Operator: refresh, hosts, torch, disconnect. Admin: routers, OLTs, Telegram, users, settings, backup.
Master: full global control and the only role that can create/delete isolated panels and master accounts.

## Master panel and isolated admin panels
On a fresh install, `admin` / `admin123` opens **Master panel → Setup master** once to create the master account
(`super` or any name). After that, the master account logs in, goes to **Master panel**, creates a panel
(e.g. `Mirpur`), and clicks **Add admin** to create that panel's admin. Each admin panel is fully isolated:
its users, routers, OLTs, hosts, ONU records, events, audit, Telegram, ACS, backup settings/files,
branding and tuning belong only to that panel. An admin can never see or change another panel or create
a master account. Master sees all panels by default and can switch to one panel from the top bar to manage
it directly; master's global branding applies to the login screen and every panel.

## Try it without hardware
`python tests/demo_server.py` starts the full UI with simulated routers, an OLT and hosts (login `admin` / `Demo-pass-123`).

## Tests
`pip install pytest && python -m pytest tests`

## Data
`config.json` (contains router passwords - mode 0600), `history.db` (SQLite), `logs/ispmon.log`.
Back up from Settings → Backup & audit.

## OLT / ONU (C-Data, BDCOM, V-SOL, HSGQ, Hioso/Haishuo, Syrotech)
Settings are on the OLT page. PON ports and ONUs are read over SNMP.

| Brand | How ONUs are read | Built-in OIDs (from the vendor MIB) |
|---|---|---|
| C-Data EPON / GPON | vendor ONU tables | status, distance, MAC/serial, Rx/Tx, temperature, voltage, learned customer MACs |
| BDCOM EPON | ifTable (`EPON0/1:3`) | `onuStatus`, `onuID` (MAC), `opModuleRxPower` / `opModuleTxPower` (0.1 dB), `onuDistance`, temperature, voltage, learned customer MACs (NMS-EPON-ONU.MIB, NMS-OPTICAL-PORT-MIB.mib, NMS-MAC-MIB) |
| BDCOM GPON | ifTable (`GPON0/1:3`) | `gponOnuStatusOnuStatus`, `onuInfoOonuMacAddress`, `gponOnuOpticalPowerRxPower` / `TxPower`, `onuDistance`, `onuSerialNum`, learned customer MACs (NMS-GPON-MIB.mib, NMS-MAC-MIB) |
| V-SOL EPON / GPON | pon.onu tables | status, MAC/serial, description, distance, Rx, Tx, temperature, voltage |
| HSGQ EPON / GPON | encoded ONU index (OLT.card.PON.ONU) | status, MAC/serial, name, distance, Rx, Tx, temperature, voltage |
| Hioso / Haishuo EPON | slot.pon.onu table | status, MAC, name, serial (the MIB has no ONU optical table) |
| Syrotech EPON / GPON | ifTable, then Auto-detect | none yet - no Syrotech MIB was supplied; use **Scan MIB** with it |
| Generic | ifTable | none |

How the built-in OIDs behave: they come from the vendor MIB documents (see `monitor/oidbook.py`, which names the MIB file for
every brand). If a column answers nothing on your OLT's firmware, the poller falls back to the ifTable and shows a warning,
so a wrong default never hides your ONUs. Anything saved on the OLT (Custom OIDs, Auto-detect, Scan MIB) overrides the defaults.
The app also warns when the OLT's `sysObjectID` shows a different vendor than the brand you chose.

**Scan MIB** (OLT page, admin): choose the vendor's MIB file(s) (`.mib`, `.my`, `.txt`, up to 2 MB total; add the imported file
too, e.g. NMS-SMI). The ONU status / Rx / Tx / temperature / voltage / MAC / serial / distance columns are listed with
their enum values and units; pick, adjust the scale, Save. For bigger files or to make a new built-in entry:
```bash
python tools/mib2oid.py --brand "Syrotech GPON" SYROTECH-GPON.mib          # readable table
python tools/mib2oid.py --python --brand "Syrotech GPON" SYROTECH-GPON.mib # entry to paste into monitor/oidbook.py
```
Optical values that an OLT sends as text (V-SOL: `-17.25(dBm)`) are parsed automatically.
For BDCOM EPON and GPON, customer router MACs learned in the OLT's FDB / user-MAC table (`1.3.6.1.4.1.3320.152.1` / `.152.2`)
are matched to the PPPoE `caller-id` automatically, so the ONU's Tx/Rx power and customer name (PPPoE comment) appear on
the OLT page, the PPPoE page, CSV exports and ONU alerts for every OLT in the same panel. Saved details in config.json (`onus`)
always win, and matching never crosses panel boundaries. ONU offline/online alerts use the OLT alert switch.

## Users limited to some routers
Settings → Users: tick one or more routers for a viewer/operator. That user sees only those routers' PPPoE customers,
interfaces, router health and torch; OLT, hosts, events and settings are closed to them. No ticks = all routers.
## ONU ↔ PPPoE
ONUs are linked to PPPoE users automatically when the OLT reports the customer router MAC (learned MAC / FDB table) that
matches a PPPoE `caller-id`, or when the ONU description matches a PPPoE username or customer name. The customer name from
the PPPoE comment and the ONU's Rx/Tx power then sync automatically across all OLTs in the panel. For anything still
unlinked, edit an ONU to save the customer name, MAC and PPPoE username (or use "Import customers" / "Suggest links").
The ONU list shows the live PPPoE session, and the PPPoE page shows the ONU, Rx/Tx power and customer for each user.

## MikroTik backup (menu: MikroTik backup, admin only)
- Makes `.rsc` (text export) and `.backup` (binary) over SSH/SFTP; files are kept in `backups/<router>/<YYYY-MM-DD>/`.
- Back up now, or schedule a daily time and weekdays (Bangladesh time). Old local files are deleted after N days; cloud copies are never deleted.
- Copies go to e-mail (SMTP), Telegram, Google Drive (folder / router / date) and WebDAV. A failed destination does not stop the others; failures appear in History and as a Telegram alert.
- Router: `/ip service enable ssh`, user with ssh, ftp, read, write, policy, test, sensitive. SSH port is set in Settings → Routers.
- Google Drive needs your own OAuth client and a refresh token (scope `drive.file`, e.g. from the OAuth Playground).
- Backup files may contain passwords - the `backups/` folder is created with 0700/0600 permissions.

## Customer routers (GenieACS / TR-069)
Menu: Customer routers. Needs a running GenieACS and routers/ONTs that contact it (TR-069). Admin sets the NBI URL (port 7557) under ACS settings.
Search by MAC, serial or ID; change PPPoE username/password and WiFi name/password; reboot (operator) and factory reset (admin).
Parameter paths are read from each device (TR-098 and TR-181); changes are logged in the audit log without passwords.

## Top destinations (dashboard)
Counts new connections from each router's connection table, groups the destination /24 by owner (ASN, looked up on ip-api.com) and shows the top 5 as a donut. Settings → Tuning turns it on/off and sets the sample interval. Needs internet access on the server.
# ISP-Monitoring-Software-V3.0.0
# ISP-Monitor-Pro
