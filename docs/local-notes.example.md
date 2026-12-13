# Local operator notes (example)

Copy this file to `%LOCALAPPDATA%\HomeThreatHunter\LOCAL-NOTES.md` and put your real
machine/network details there. The tracked repository must not contain them.

## Example

- Repository: `C:\path\to\ThreatHunter`
- LAN: `192.0.2.0/24` on *Ethernet*
- Gateway: `192.0.2.1`
- Known device examples: `192.0.2.23` (PC), `192.0.2.87` (smart-home device)
- Interesting outbound destination: `203.0.113.132:27018`
- Unresolved installer: `C:\Users\you\Downloads\example-setup.exe`
- Vendor services: `VendorService.exe` on ports 9012/9013
- Driver names from the last scan: `driver-a.sys`, `driver-b.sys`
- Sysmon: service running; event 22 enabled
- Current open findings: 0 high, 0 medium, 0 low

The addresses above are documentation ranges (RFC 5737) and are intentionally not real.
