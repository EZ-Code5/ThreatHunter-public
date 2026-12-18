# Home Threat Hunter

A local, defensive threat-hunting dashboard for one Windows 11 PC. It reads what
Windows already knows about itself — Defender's health, what starts automatically,
and whether the boot/driver/protocol configuration has been weakened — and reports
it in one place with an explanation for every finding.

It is **not** an antivirus. Windows Defender stays your primary protection and this
app never changes a Defender setting, a firewall rule or a UAC prompt.

**Documentation:** this file is the operator manual. The project is MIT-licensed;
report vulnerabilities through the private process in `SECURITY.md`. CI runs on
`windows-latest` with Python 3.12 (`ruff` + `pytest`). Internal design notes, changelog and
build history stay in the private development repository. Real machine and network notes
belong in `%LOCALAPPDATA%\HomeThreatHunter\LOCAL-NOTES.md`, never in Git.

---

## Safety model (non-negotiable)

| Rule | How it is enforced |
|---|---|
| Local only | Uvicorn binds to `127.0.0.1`. `Host`, `Origin` and a per-install token are checked on every request. |
| Nothing is deleted by the app | Disabling an auto-start entry writes a JSON backup first; every hardening action is undoable from the audit log. The app never deletes files itself; an explicit Uninstall asks `winget` to remove the program, which the user confirms. |
| Software changes are explicit | Update and Uninstall run winget only after a confirmation. They are not reversible, unlike every other action, and each attempt is recorded. |
| Never weakens security | No Defender exclusions, no firewall changes, no UAC changes. The only system writes are the nine reversible hardening actions, with UAC, backup and undo. |
| Server never elevated | Long jobs run in a separate worker process. The optional elevated worker lives only for one scan or one hardening action. |
| Secrets stay in the OS | API keys go to Windows Credential Manager, never to SQLite or the log. |
| Fail soft | Every module is optional. A blocked command or missing key marks that source "unavailable" instead of crashing. |

## Status

| Phase | Scope | State |
|---|---|---|
| 0 | Skeleton, SQLite schema + migrations, settings, session/CSRF layer, job queue, findings engine, UI shell, `doctor` | done |
| 1a | Defender health, configuration drift, detection history | done |
| 1b | Persistence: Run keys, Winlogon, IFEO, AppInit, Active Setup, Startup folders, scheduled tasks, services, WMI | done |
| 1c | Autoruns completeness (shell extensions, HKCU COM hijack, BootExecute, security providers, netsh helpers) + browser extension permission scoring | done |
| 1d | Reversible actions: disable/restore Run values, Startup shortcuts, scheduled tasks; audit log with undo | done |
| 2 | Change watcher, file checker, VirusTotal / MalwareBazaar | done |
| 3 | YARA + IOC threat scan, DNS matching, encrypted quarantine | done |
| 4 | Home network scanner | done |
| 5 | Account hygiene (HIBP, Pwned Passwords, CSV reuse) | done |
| 6 | Scheduling, toasts, HTML reports | done |
| 7 | Event-log hunting, Amcache forensics, USB history | done |
| 8 | Clickable filters, remediation guidance, scan-run detail, CIS L1 baseline | done |

## Requirements

* Windows 11 (works on Windows 10 too), x64
* Python 3.12 from python.org (3.13 should work; the pinned wheels were validated on 3.12)
* No administrator rights required. Some checks are richer when run elevated.

## Install

```powershell
cd C:\path\to\ThreatHunter
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

That creates `.venv`, installs the pinned dependencies and runs `hth.cli doctor`.

## Run

```bat
run.bat
```

The server starts on a free port near 8765, prints a tokenised URL and opens your
browser. The token is stored in `%LOCALAPPDATA%\HomeThreatHunter\session.token`, so
a bookmark keeps working across restarts.

For a Desktop icon, run once:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\create_shortcut.ps1
```

It creates **Home Threat Hunter.lnk**, pointing at `run.bat` with the minimized console and
the dashboard opening in your browser.

### Manual scans and automatic feeds

Under **Settings → Background runs**, leave Nightly audit and Quick threat scan
disabled to run scans manually. Use **Run full audit** on the dashboard or **Quick scan**
under Threat scan when ready. **Update domains** works independently.

Enable **Feed update** on its own for automatic intelligence downloads. This task
can catch up after a missed start. Check **Windows results** for the missed count,
catch-up setting and last exit code. URLhaus retries temporary connection failures.
Feed errors distinguish transport, authentication, HTTP status and invalid data
without displaying keys; other feeds continue and cached indicators stay in place.

### Upgrading from 1.37.0 or earlier

1. Close the previous app after outstanding jobs finish. Start `run.bat` from the
   checkout you want to keep. First use upgrades the database to the current schema
   (v36 at 1.48.0). It saves a pre-upgrade copy in
   `%LOCALAPPDATA%\HomeThreatHunter\backups\db`. Keep the copy if you may need to return
   to an earlier version. Older code cannot open a newer schema.
2. Open **Settings → Background runs** and select **Check Windows results**. For each
   **Old launcher** entry, review the time and interval, then choose **Repair launcher**.
   This replaces just that registration using the displayed schedule. It points Windows
   at the checkout's absolute `run_hth.py` path. Repeat after moving the checkout.
3. After the next scheduled time, compare **Check Windows results** with the recorded
   attempt and last success. Windows can refuse a start before Python runs. Check Task
   Scheduler history, sign-in and power conditions if there is no matching app attempt.
   A manual run does not prove that the timer worked.
4. If the Explorer right-click integration was installed by an older release, remove it
   and add it again under **Settings → Right-click menu** to refresh its command.

### First run

1. Open **Setup** for a checklist that is built from this PC's database, not from the
   README: first audit, one elevated audit, feeds, keys, scheduled tasks, triage.
2. Open the dashboard and press **Refresh & scan** for the everyday path: feeds, software
   inventory, full audit, connections and a quick threat scan, with a stage-by-stage progress
   panel. The individual buttons remain for one-off checks.
3. The first persistence scan records a **baseline** without raising 600 "new entry"
   findings — from then on, only actual changes are reported.
4. **Full audit (elevated)** prompts for administrator rights once, runs the extra
   boot/driver checks, then exits. Use **Refresh & scan (elevated)** when you also want
   Sysmon event 22, the Security log and audit policy in the same run.

## What each check does

**Defender health** (`defender`) — real-time protection, tampering protection,
signature age, PUA/cloud setting, ASR rule count, recent detections, and the
exclusion lists. A standard user cannot read exclusions; the check then reports
`unavailable` instead of inventing a finding. Two buttons on the dashboard update
the signatures or run a quick scan — unelevated, using Defender as configured,
changing no setting.

**Boot, driver and protocol posture** (`security_baseline`) — `bcdedit` test-signing
and integrity checks, running drivers with no valid signature, firewall profiles,
UAC, WDigest cleartext credentials, LLMNR, RDP, SMBv1, WinRM, and **known-vulnerable
drivers**. The driver check downloads the free LOLDrivers database on request (about
36 MB) and keeps a 2,235-hash local cache; running drivers are hashed and matched
offline. A match is a medium finding, never a block or removal.

**Winsock/LSP providers** - read-only inspection of the transport and namespace catalogs.
A provider DLL outside the Windows directory, or one that is unsigned/invalid, is medium; a
known third-party signer or a missing DLL is low. Microsoft and valid catalog entries are
silent, and a clean catalog auto-resolves the finding. No provider is removed or disabled.

**Restore health** (`restore_health`) - a read-only dashboard tile showing whether System
Restore is enabled in the registry, the VSS service state, shadow-copy storage used/maximum
and the latest restore point. It is informational only: nothing is changed and no finding is
raised. Shadow storage and restore points need administrator rights on Windows and show
`unavailable` unelevated, while the registry and VSS values still appear.

**Patch posture** (`patch_posture`) - a read-only dashboard tile showing the Windows
build/display version, the latest installed update, pending-reboot flags and the
Windows Update service state. It never runs Windows Update, changes a service or
raises a finding; values Windows denies to a standard user show `unavailable`.

**Persistence auditor** (`persistence`) - 600+ auto-start artefacts across 16
locations, including **Print Monitors**, **LSA Security/Authentication/Notification
packages** and **Chrome/Edge/Firefox native-messaging hosts**, each with its resolved path,
hash, publisher and signature verdict.
Signatures are resolved through `WinVerifyTrust` first and `Get-AuthenticodeSignature`
in one batched call for catalog-signed binaries, then cached by path + size + mtime.
The first scan of a newly added source is recorded silently, so stock Windows entries
do not appear as "new".

**Change watcher** (`changewatch`) — baselines the hosts file, Startup folders,
PowerShell profiles, browser extension manifests and any paths you add. Reports
added/modified/removed files once; **Accept** refreshes the baseline for that path.
A **ransomware canary** raises a High finding for a ransom-note filename, an
encrypted extension (`.locked`, `.encrypted`…) or 50+ files changing in one root
during one scan; the threshold is adjustable.

**File checker** (`filecheck`) — one pass for SHA-256/SHA-1/MD5, a magic-byte type
sniffer, the Authenticode verdict and publisher, and hash reputation from
VirusTotal and MalwareBazaar. Files are never uploaded: only the SHA-256 is sent.
Drag a file onto the page, or paste a path. The optional right-click
"Check with ThreatHunter" entry (Settings) runs the same analysis.

**Threat scan** (`threatscan`) — YARA Forge rules (5,000+) plus every loaded
indicator across four phases:

| Phase | What it does |
|---|---|
| Files | quick (abused extensions) or full, with a cache skip-list and 4 worker threads |
| Processes | every distinct running executable, hashed and matched |
| Network | live TCP/UDP peers against IP indicators; a connection to a Feodo C2 is High |
| DNS | the resolver cache **plus Sysmon event 22 DNS queries** against domain indicators, with history in `dns_history` |

Sysmon event 22 is read from the last 24 hours when the Sysmon log is available. Windows
restricts that channel to administrators, Backup/Server Operators and Event Log Readers, so a
standard-user scan uses only the resolver cache. The elevated scan and the
**Refresh & scan (elevated)** button read both. Shared-hosting hosts (`github.com`, `discord.com`,
`amazonaws.com`, `pages.dev` and similar) are recorded in DNS history but never raised as
domain findings, because only the URL path makes those malicious and the app does not match paths.
Memory scanning is opt-in and elevated: up to 8 processes × 48 MB in 1 MB chunks.
A string straddling a chunk boundary can be missed — that is the documented
trade-off. Feed downloads are rate-limited per provider, and a 429 or 5xx is
retried twice with exponential backoff (honouring `Retry-After` when sent), so a
shared free-tier quota does not silently cost you a lookup. URLhaus adds active/recent
hostnames from its small hostfile export, using the same abuse.ch key and a Settings toggle.
OpenPhish stores public phishing URLs and separate host context. URLhaus supplies hostnames.

**YARA rules** (`/yara-rules`) - all 5,000+ Forge rules in one searchable, paginated table
(rule name, namespace, tags, tag-derived ATT&CK techniques, match count, last match) with
Mute/Enable and **Ask AI** per rule. The Threat scan summary cards are links: **YARA rules**
opens this list, **DNS names** opens Observed domains, and **Indicators** jumps to the Intel
sources panel.

**Quarantine** — files are sealed with DPAPI (unreadable to other accounts, not
executable), verified by re-deriving the hash *before* the original is removed,
and restorable from the Threat scan or Audit pages. Restore never overwrites.

**Home network** (`network`) — discovers devices with a ping sweep plus the ARP
table, probes the common port list, resolves vendors from an OUI table (downloaded
automatically on the first scan from Wireshark, falling back to nmap), names devices
through reverse DNS and NetBIOS, and identifies what they are from hostname, vendor,
SSDP/UPnP announcements and open ports. Flags new devices, risky ports
(Telnet/SMB/RDP) and MAC vendor changes, and records every external destination so a
*new* one stands out.

**Open ports on this PC** (`listeners`) — every listening socket, the process that
owns it, its signature, and whether the port is expected. Catches "something is
listening on 4444", an unsigned program reachable from the network, or a binary in a
user-writable folder. The first run is a silent baseline.

**Installed software** (`software`) - one inventory of every app in Windows Add/Remove
Programs, merged with `winget upgrade`. 71 registered apps plus any winget/Store packages that
do not register there. Green = winget reports no newer version, red = an update is available,
amber = the installed version could not be read. The **Only apps needing updates** filter and
search narrow the list; sortable columns. Each update row can copy a `winget upgrade --id …`
command or run it after confirmation; "Update all" is a separately confirmed batch.
**Uninstall** is also per-row, after a confirmation: the app asks `winget uninstall` for the
known package ID or the exact registered name. It never runs a registry uninstall string and
never deletes files itself. Both updates and uninstalls are explicit exceptions to the
undoable-actions rule: each is recorded with winget's answer and cannot be reverted from here.
Recent update and uninstall attempts have an **AI** action with **What happened?** and
**Anything unusual?**, answered from the stored state and winget output.
Some installers/uninstallers ask for administrator approval themselves; the server never
elevates.

**World map** (`connections`) — snapshots the established public connections of this
PC and places each destination country on a world map, with arcs from your approximate
location. Destination addresses are resolved locally against the offline DB-IP country
database (downloaded on demand, 4.5 MB); no destination IP is uploaded. Only the
"you are here" dot comes from ipinfo.io, once a month, and it can be turned off in
Settings. It is a snapshot, not a packet capture.

**OTX checks** — "Check peers with OTX" on the map (and "Check with OTX" on the domains
page) sends the listed addresses or names to AlienVault OTX only when you press it. The
answer is cached per entity (a day for hits, a week for clean results) and shown as
`clean` or `N pulses`. A hit is a lead, not a verdict: community pulses include junk and
shared addresses, so it starts at Low and only reaches Medium with a malware/C2 tag.

**Observed domains** (`/domains`) shows DNS names collected on this PC. Choose
**Update domains** to read the Windows resolver cache and check names against local
indicators and the watchlist. No full scan runs. The page
refreshes automatically, keeping the selected time window and filter. Choose **All**
to include older names.

**Update domains** also asks Windows to check the digital signatures of executable
files at previously recorded requester paths, even if the DNS cache is empty.
The last recorded app shows the verdict and available publisher. Click the app
for the check time and signatures for other apps querying the same domain.
Unsigned, invalid, untrusted and unavailable are separate outcomes. Windows
checks the current file. A signature alone cannot establish safety or prove which
file version ran earlier. No file is uploaded.

If the original path is gone, the history shows **Original file missing** and may add
a separately verified installed copy when Windows confirms the same package identity
or the Office ClickToRun service update. That copy is evidence about a different file,
with its own check time. Sysmon Event 22 entries without a usable path are kept as
**Unidentified process** and are not signature-checked.

**Package verified** means Windows confirmed an eligible Store or system package
and the current file matched its signed block map. The history shows the package
identity and publisher separately from the executable's own signature. This fallback
applies only to unsigned files in standard WindowsApps locations, registered to the
worker's user. Invalid and untrusted file signatures retain their original verdicts.
**Package file mismatch** means the bytes differ from the signed record.
**Package unverified** means there was insufficient evidence to verify coverage.
Click **Update domains** to refresh saved requesters even with an empty DNS cache.

Each update checks up to 256 distinct paths, prioritizing unchecked and older
results. Only ordinary files on fixed local drives qualify. Missing, inaccessible,
linked, changed or unsupported paths can show Unavailable. Signature records
expire with the last retained request for each path.

For application details, select **Include Sysmon** and click **Update domains**.
Approve the Windows prompt for the DNS worker. The app reads up to 5,000 Sysmon
event 22 records from the last 24 hours and up to 5,000 DNS cache records.
Each name counts once per update. The time filter uses its latest observation.
Search for a specific domain if it falls outside the 200 displayed rows.

**Last recorded app** shows the latest available requester and its query time.
Click the executable name to see all retained queries, including other applications,
full paths and Pacific timestamps with seconds. Previously imported events are
deduplicated. Request details are local and use the telemetry retention limit
of 30 days or the shorter configured retention. The cache has no requester
information. **Not recorded** means no usable app and time were saved.
First and last seen are collection times, separate from the actual query times.

An empty read preserves earlier history. If a source is
unavailable, the result explains which one and keeps data from the other source.

The last completed DNS check includes standalone updates and successful threat scans,
including the scan inside Refresh & scan. The scheduled quick scan also collects DNS.
The nightly audit and feed update do not collect local DNS history.

The list includes addresses, countries and local indicator matches. **Check with OTX**
sends the listed names to OTX. **Check VT** sends the selected name to VirusTotal.
Click or right-click a name and select **Check Cisco Talos** or **Check VirusTotal**.
The chosen service receives the domain in a new browser tab. These links open reputation
reports without an app API key. Opening the menu alone sends nothing.

**URL evidence** means a feed reported a URL on this host. DNS cannot establish a
visit to that path. A URL alone never generates a domain finding or implicates child
domains. Direct domain indicators and watchlist matches still use their own rules.
The app does not collect browser history. Older URL records may have lost path case
and older OpenPhish records have only a hostname until the next matching feed import.

Safety rails: only RFC1918 ranges, never larger than a /24, carrier-grade NAT
(Tailscale) refused, virtual/VPN adapters skipped, and **every scan requires a
confirmation checkbox**.

**Local watchlist** (`/watchlist`) — your own hashes, domains, IPs and paths with a note. They are
stored only in the local database and matched on every threat scan: hashes/paths against scanned
files and processes, domains against DNS history (including Sysmon event 22), IPs against live
connections, and paths/hashes against persistence entries. A hit is a medium finding. The page
shows first added, last matched and match count; nothing is uploaded or blocked automatically.

**Certificate stores** (`/certificates`) — read-only snapshots of the LocalMachine and CurrentUser
Root, CA, AuthRoot and Trust stores. The first successful read of each store is a silent baseline.
A new root/CA is a medium finding (MITM or corporate-proxy signal), a new trusted publisher is
low, and a removal is info. No TLS traffic is intercepted. The collector runs in the full audit
and Refresh & scan.

**Local AI (optional)** - a finding's evidence drawer has **Explain locally** and **Ask
locally**, plus **Benign vs malicious**, **What to check next** and **Explain matched YARA rule**
where a threat-scan finding has a rule. Each Findings row, event-log finding, YARA rule, domain,
software package and certificate also has a small **AI** action that opens the same drawer, with a
spinner while the request is in flight. Domain, certificate and software drawers add quick prompts
such as **What do we know?**, **Who issued it?** and **Version and update**; timeline events add
**What does it mean?** and **What next?**, and every answer has **Copy**, which writes a Markdown
heading, source line and answer text. Ask locally answers
from that finding's
evidence, guidance and up to five related open findings selected by local TF-IDF (no embeddings
or network). Triage groups have **Explain group locally** and **Ask group locally**, and the
dashboard has **Today's brief** plus **What changed since yesterday?** from the deterministic
digest. **Ask about this PC** at the top answers questions from a deterministic posture facts
object (findings, incidents, scans, failing checks, domains, software, anomalies). Findings also
has an **Ask in plain English** filter that maps a question to severity,
module, status, text and a day window. It calls
only a loopback OpenAI-compatible endpoint (127.0.0.1/localhost) and is disabled by default.
Configure it in Settings; the API key is optional and stored in Credential Manager. If
Qwen4/Unsloth is off, unreachable or returns an empty answer, the page shows a friendly error
and every deterministic check keeps working. Summaries are cached; the model gets no tools,
cannot change severity/triage, and is told to treat evidence as untrusted data.

**Accounts** (`accounts`) — breach exposure for your email addresses (HIBP, needs
a paid key), a single-password k-anonymity check that sends only 5 characters of
the SHA-1, and a local reuse audit of a password-manager CSV. Passwords are never
stored; the tests assert that by dumping every text column in the database.

**Event logs and forensics** (`eventlog`, `forensics`) — eight high-signal Windows
events (log cleared, service install, account created, admin group change, task
create/delete, failed-logon bursts), **process-creation command-line hunting on 4688**
(vssadmin shadow deletion, bcdedit tampering, encoded PowerShell and the rest of the
LOLBin set), Amcache execution history, and USB storage history. No Hayabusa, no
external rule engine. **Collect execution history** marks the job partial with the
reason when Amcache is unavailable; a readable hive with no records shows a separate
empty result, and USB history is kept either way.

**Sysmon is optional and not required.** If it is installed, the event-log collector detects the
service and reports which event IDs are present. Event 1 adds two process-creation checks
(process creation from a temporary folder, and a document reader or browser spawning a shell);
**event 22 adds DNS-query history** to the threat scan. Windows hides the Sysmon channel from
standard users, so event 1/22 are read by an elevated audit or scan; the page says when an
elevated run is needed. Everything else still works without Sysmon.

**Reports and scheduling** — a self-contained HTML report of everything above, and
optional per-user Task Scheduler entries (`\HomeThreatHunter\`) for a daily audit, a daily
quick threat scan and an interval feed refresh. Settings lists all three with their state;
each can be enabled or disabled on its own, the two daily times can be changed, and the feed
interval and start time can be changed. Re-timing recreates only that task and is recorded
in the audit log. The quick scan is the task that refreshes the DNS snapshot behind Observed
domains; the nightly audit does not run the threat scan.

The dashboard shows the last complete audit and the latest attempt separately. A completed
audit within **Refresh & scan** counts even if a later stage fails. **Partial** means some
checks were unavailable or failed. Open the coverage details to see which checks ran.
The app keeps completed results. A scheduled partial run returns code 3 to Windows.
Settings distinguishes scheduled attempts from the most recent successful scheduled run.

**CIS Windows 11 baseline** (`cis`) - 63 standalone L1-aligned checks (account policy,
local security options, administrative templates, Defender, network exposure, audit
policy) with a score and a grade from A to F. Every control shows expected vs
observed, and failing ones explain why they matter and how to fix them. Each run
appends to a score history with a sparkline and a table, so progress is visible.
Unreadable controls (admin-only) are counted as unknown and excluded from the score.
This is an L1-aligned subset, not a certified CIS-CAT assessment.

**Every finding explains itself** — a *what it is / why it matters / how to fix it*
block with a copyable command where one exists. Click a finding title to open the
same evidence and fix in a side drawer without leaving the list; Esc closes it.
Commands have a Copy button. Findings are never fixed automatically. The separate
**Hardening** page can apply nine named system settings, always showing the exact
command, asking for UAC, writing a JSON backup and recording an undo.

**Plain-English glossary** (`/glossary`) — short definitions for the technical terms
used on findings: ATT&CK, C2, IOC, LOLBin, ASR, PUA, DoH and the rest, with a filter
box. Linked from every guidance block.

**Since yesterday** — a dashboard strip and a completion toast summarising new
findings, auto-starts, devices, listening sockets, outbound destinations and
first-seen domains from the last 24 hours. **New (24h)** includes findings first seen
in that window and still awaiting review. Older open findings seen in the window are
counted separately as reopened or seen again. **What changed?** uses the same digest.
An acknowledged finding still counts as open. Only new findings enter the review queue.

Feed health shows how many sources were current at the last check. A failed update or
a last success over 24 hours ago flags that source even if another feed just updated.
Disabled sources are excluded after the next update. Repeated downloads and changes to
network-only indicators leave the file cache in place. Changed file hashes, file watches
and YARA rule settings trigger reinspection on the next applicable scan.

**Triage inbox** (`/triage`) - new findings grouped by module and reason, so the
ten "new device" rows are one decision. Expand a group to see all affected titles.
Bulk false positives change status only. To add an allow-list entry, review the
individual finding. Bulk Acknowledge / False positive /
Resolve, checkboxes for cross-group batches, and J/K/A/F/R shortcuts. Data tables
sort when you click a column heading, and severity chips carry an icon as well as
a colour.

**Incidents** (`/incidents`) - open findings correlated by a shared path, hash, IP, domain,
service, task or extension. Stock system paths, common host binaries and hash-only hubs are
filtered out. Each incident has a merged oldest-first timeline of member findings plus scans, jobs,
actions, certificate changes, CIS and watchlist events, an AI explanation with quick prompts, and
an expected-key allowlist for benign shared entities.

**Reversible hardening** (`/hardening`) - nine changes: disable LLMNR, AutoPlay/AutoRun,
PowerShell script-block logging, SmartScreen, hide the last user, block anonymous
enumeration, SMB signing, NTLMv2-only, and 4688 command lines. Each shows the
registry/auditpol commands and the current value first. Applying launches an
elevated worker through UAC, backs up the previous values, verifies the result and
can be undone from the same page or the audit log. No firewall, UAC or Defender
setting is touched.

**The dashboard answers first** — one coloured sentence ("2 things need attention ·
CIS 61% · feeds 3 days old") and up to three links to the next action, built from the
same counts as the cards below. It is not a security score: it only reports what is
actually failing or stale.

**Refresh & scan** is the everyday dashboard button: update feeds, install YARA only if
missing, refresh the software inventory, run the full audit, refresh connections and finish
with a quick threat scan. A persisted stage list shows pending/running/done/failed and the
current substep, and stays visible after the run. It runs unelevated; the separate
**Refresh & scan (elevated)** button adds Sysmon event 22, the Security log and audit policy
after one UAC prompt. Both exclude the home-network scan, OTX/HIBP lookups and the 36 MB
driver DB.

**Timeline** (`/timeline`) joins findings, scans, CIS history, actions, certificate changes,
jobs and watchlist hits into one reverse-chronological view. **Unusual activity** lists daily
counts that are at least 3 and twice the previous week's mean, and the local model can explain
the deltas. **Settings → Backup and restore**
downloads a JSON bundle of settings, allow-list, watchlist and triage decisions; import offers
merge or replace and excludes Credential Manager secrets. Format 2 exports human decisions,
excluding automatic closures and older resolutions of uncertain origin. Import reports
skipped format 1 resolutions and leaves the local decision in place. The bundle contains
no scan history. File-association commands are
baselined separately, so a later change to a user-writable target is medium.

**The interface is a dark SOC console** — near-black surfaces, cyan accents, a sensor
card in the sidebar, grouped navigation (Overview / Detect / Environment / Records), a
top bar with findings search, a live status ticker and the Pacific clock. One amber
**needs admin** badge appears until an elevated audit has run, with a single button and a
short list of what it unlocks. Dark is the default; the sun/moon button switches to light
(or auto in Settings) and the choice is stored. It is plain CSS, no build step, inspired
by a commercial SOC template without copying its code.

**All timestamps are Pacific Time (British Columbia)** in a 12-hour clock -
`12:34pm`, `yesterday 9:05am`, `1 Dec, 9:05am`. Data is stored in UTC; the conversion
happens at render time.

**Findings** - searchable (title, description, evidence), filterable by severity,
module, status and a seen-within window (24 h, 7, 30 or 90 days), tagged with MITRE ATT&CK
techniques where the mapping is certain, and each one carries a *what it is / why / how to fix*
block. An acknowledgement covers the current occurrence. When a complete state or software
check confirms the problem is gone, a later recurrence returns to the queue. Manual resolutions
and false positives persist. The current view exports to CSV or JSON
from the same page.

**Scan detail** — each scan run has its own page: what it inspected, what it skipped,
what was unavailable (for example an empty DNS cache), which findings it raised, and
which files matched YARA. Each run saves its own evidence, even for an existing inbox item.
The file table shows up to 25 matches and a separate total. Older runs show **Incomplete
history** where earlier evidence cannot be reconstructed. Run details expire with their
scan, after 30 days or the configured retention period if shorter.

**Drift detection** — every posture check stores its previous status. A setting that
moves from `ok` to `warn`/`fail` raises a finding, because that is exactly what
malware does first.

## Findings, severity and noise control

* Severity is capped at **Medium** unless a collector supplies hard evidence, which
  is why "unsigned binary" is Medium and only "real-time protection off" is High.
* `dedupe_key` means the same problem is reported once and counted, not duplicated
  on every scan.
* WMI subscriptions are Informational: a stock Windows install ships one.
* Browser extensions are scored by requested permissions; `<all_urls>` alone is not
  enough to be Medium (every ad blocker needs it).

## Data locations

| Path | Contents |
|---|---|
| `%LOCALAPPDATA%\HomeThreatHunter\hunter.db` | SQLite database (WAL) |
| `...\session.token` | UI token, 0600 |
| `...\backups\registry\*.json` | original registry values captured before disabling |
| `...\backups\startup\` | Startup-folder items moved aside by a disable action |
| `...\logs\hunter.log` | reserved for the app log |

Credentials live in Windows Credential Manager, under the service name
`HomeThreatHunter`.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check hth tests
```

The default suite is offline and touches nothing: subprocess calls and HTTP are
mocked. The one destructive test is opt-in, because it creates and then removes a
real HKCU Run value:

```powershell
$env:HTH_ALLOW_REGISTRY_TESTS = "1"
.\.venv\Scripts\python.exe -m pytest tests/test_persistence_registry.py
```

## Command line

```powershell
.\.venv\Scripts\python.exe -m hth.cli doctor          # environment + schema check
.\.venv\Scripts\python.exe -m hth.cli serve --open    # the dashboard
.\.venv\Scripts\python.exe -m hth.cli audit           # all collectors, no UI
.\.venv\Scripts\python.exe -m hth.cli audit --kind defender
.\.venv\Scripts\python.exe -m hth.cli check --path "C:\Users\you\Downloads\setup.exe"
.\.venv\Scripts\python.exe -m hth.cli feeds            # refresh OTX / ThreatFox / Feodo
.\.venv\Scripts\python.exe -m hth.cli yara             # download + compile the rule pack
.\.venv\Scripts\python.exe -m hth.cli scan             # quick scan
.\.venv\Scripts\python.exe -m hth.cli scan --full --memory
.\.venv\Scripts\python.exe -m hth.cli audit --kind eventlog
.\.venv\Scripts\python.exe -m hth.cli audit --kind forensics
.\.venv\Scripts\python.exe -m hth.cli report --open   # HTML snapshot
```

## Uninstall

1. Stop the app.
2. Delete the project folder.
3. Delete `%LOCALAPPDATA%\HomeThreatHunter` (database, backups, token).
4. Remove stored credentials: Windows *Control Panel → Credential Manager →
   Windows Credentials →* entries starting with `HomeThreatHunter`.

Nothing is written outside those locations. No service, driver or scheduled task is
installed until phase 6 (and then only if you press the button).

## Known limitations

* **Services are read-only.** A stopped service can break Windows, so this app never
  disables one.
* **Exclusion lists need admin.** Unelevated, that check reads `unavailable`.
* **No scheduled task disabling for system tasks** without admin (they will fail with
  a clear message instead of half-working).
* **Browser extensions:** only `manifest.json` / `extensions.json` are read. Cookies,
  `Login Data` and session stores are never touched.
* **VirusTotal free tier** allows 4 lookups/minute, so checking many new files queues
  and waits by design; results are cached by hash afterwards.
* **Dragged-in files** are copied into the app cache because browsers never reveal a
  real path; that copy is analysed and then deleted. Pasting a path avoids the copy.
* **Change watcher** compares the extension manifests for browser profiles, not their
  working files (LevelDB churns constantly and would drown the page).
* **A quick scan took 129 s for 8,246 files** on an 8-core desktop CPU; repeat scans are
  incremental (path + size + mtime) and took **11 s**. A file edited in a way that
  preserves size and mtime is not rescanned. After a feed or YARA update the next
  scan re-inspects everything once, so new intelligence is applied to old files.
* **"False positive" allow-lists the file or indicator**, so future scans skip it.
  Remove entries on the Audit log page if you change your mind.
* **Retention** deletes closed findings and telemetry older than `retention_days`
  (30 days for scan bookkeeping). Open findings are never removed.
* **YARA Forge `core` still produces some expected matches** (for example RMM tools
  such as an RMM tool). Mute rules you disagree with on the Threat scan page.
* **Memory scans** are capped at 8 processes × 48 MB in 1 MB chunks, so a payload
  split exactly across a chunk boundary can be missed. Protected processes refuse
  the handle entirely.
* **No threat-intel keys?** YARA still works. Indicators simply stay empty and the
  Threat scan page says so.
* **Network scanning needs your confirmation every time** and refuses anything wider
  than a /24. Virtual/VPN adapters and carrier-grade NAT (Tailscale) are skipped.
* **Amcache needs administrator rights and the optional `regipy` parser.** A missing
  parser or unreadable hive is reported as unavailable and marks the job partial;
  only a readable hive with no records is treated as empty. USB history runs separately.
* **Shadow storage and restore points need admin.** The Restore health tile reports
  them as `unavailable` when unelevated instead of prompting for UAC.
* **Patch posture is informational.** The tile reads the Windows build, installed
  updates, pending-reboot flags and the Windows Update service state; it never runs
  Windows Update or changes the service. Stale pending-file-rename entries can keep
  showing a pending reboot until Windows clears them.
* **Software updates are not undoable.** The Update buttons install the newer version with
  winget after a confirmation; they do not elevate, and an installer that needs admin will
  ask itself. A failed attempt is recorded in Recent update attempts, not retried. A batch
  runs one package at a time; close the app being updated first.
* **The world map resolves country only.** DB-IP Lite has no city coordinates, so each
  destination is placed at its country label point. The dot means "this country", not
  "this address". Destination IPs never leave the machine except when you press the
  OTX button; that action is explicit and cached. The monthly ipinfo.io lookup for your
  own location can be disabled in Settings.
* **OTX pulses are community data.** A hit is a lead: shared, sinkholed and stale
  addresses appear, and pulse names are sometimes junk. The summary starts at Low and
  only rises with a malware/C2 tag; triage it like any other finding.
* **Observed domains has gaps.** The Windows resolver cache can be empty. If Sysmon DNS
  logging is absent or inaccessible, names missing from that cache will be absent from
  the scan. Previously collected names can remain in history.
* **Hardening needs UAC.** The server stays unelevated; a change runs in a short-lived
  elevated worker. If the prompt is cancelled nothing happens. The page writes a JSON
  backup first, but if Windows itself is damaged, restoring still requires approval.
* **The digest counts first-seen rows.** The first listener or device inventory will
  appear as "new" in the first 24 hours; that is the baseline, not a change.
* **No browser URLs, no real-time DNS.** The app never reads browsing history, page URLs,
  cookies, TLS SNI or network packets. DNS observations are snapshots taken during
  **Update domains** and manual or scheduled threat scans.
* **Prefetch and ShimCache are not implemented.** Both need per-build binary parsers;
  a half-working parser would be worse than saying so.
* **Vendor names need a one-click download** (`Update vendor data`), which now also
  happens automatically on the first scan. If both public tables are unreachable the
  column says "unknown" instead of failing the scan.
* **Device type is a guess.** It is inferred from hostname, vendor, SSDP and open
  ports. Phones and IoT gear that block every probe will stay "Unknown device";
  name and trust them once and the page remembers.
* **Scheduled tasks and the right-click verb are opt-in** in Settings and reversible.
  There is no tray icon; `run.bat` is the launcher.
* **Toasts are optional** — `win11toast` is wrapped so a missing or broken WinRT
  session just means no notification.
* **`rundll32`/`regsvr32` payload resolution** follows one level of indirection; a
  deeply nested launcher chain is reported from its first binary.
* **Elevated scans** rely on UAC. If you decline the prompt, nothing runs.
* **Tamper protection** can prevent Defender settings from being read even elevated;
  the check reports what it can see and never claims more.

## Architecture in one paragraph

`hth serve` is a FastAPI app on loopback that owns the UI, the job queue and all
actions. Every long task is a separate `hth worker` process that writes progress and
results into the same SQLite database (WAL, `busy_timeout`), so a browser refresh or
a worker crash never loses the run. Collectors return plain dataclasses; the findings
engine assigns severity, deduplicates and stores them; actions write a backup and an
undo payload before touching anything.
