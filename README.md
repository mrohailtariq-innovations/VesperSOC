# SOC Tool - Personal Security Operations Center

A real-time, single-host SOC pipeline for Windows: four collectors feed
normalized events onto an event bus, a hybrid detection engine (YAML
rules + a lightweight anomaly model) scores them, an alert manager
dedupes/persists/notifies, and a Textual TUI shows it all live.

No fake data anywhere - every event comes from something actually
happening on your machine: real Windows Event Log entries, real packets,
real process launches, real registry changes, real file edits.

## 1. What was tested where (read this first)

This project was built and tested in two environments, because two of the
four collectors use Windows-only APIs that don't exist off Windows:

| Module | Tested how |
|---|---|
| Event bus, SQLite store | Real concurrent multi-thread load test |
| Rule engine (all 10 rules) | Real end-to-end: threshold logic, dedup, false-positive checks |
| Anomaly engine | Real IsolationForest fit/predict, warm-up behavior, false-positive rate, genuine anomaly detection - **found and fixed two real bugs** during testing (see "Anomaly engine honesty notes" below) |
| File Integrity collector | Real `watchdog` observer against real files: create/modify/delete |
| Process collector (psutil half) | Real process spawn/detection |
| Network packet parsing | Real synthetic packets via scapy (SYN, SYN-ACK, ARP, simulated port scan) |
| Alert manager | Real cooldown/dedup, severity gating, notifier-failure resilience |
| TUI dashboard | Real headless Textual run, real live data, real timer-driven refresh |
| **Windows Event Log reads** (`win32evtlog`) | Parsing logic tested with mock records matching pywin32's real shape; the actual `OpenEventLog`/`ReadEventLog` calls only run on Windows - **verify on your host** |
| **Registry reads** (`winreg`) | Diff algorithm tested with real dict scenarios; the actual `winreg.OpenKey`/`EnumValue` calls only run on Windows - **verify on your host** |
| **Live packet capture** (Npcap) | Requires the actual Npcap driver + admin - **verify on your host** |

That's an honest map of what's proven vs. what needs your machine's final
confirmation - which is exactly what Day 2 testing below is for.

## 2. Setup

```powershell
# 1. From the project folder, create and activate a virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# If PowerShell blocks the activation script:
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt
```

**If `import win32evtlog` fails after installing:** run the pywin32
post-install script once:
```powershell
python venv\Scripts\pywin32_postinstall.py -install
```

**Npcap:** you've already installed it. If you ever reinstall, make sure
"Install Npcap in WinPcap API-compatible Mode" is checked.

**Administrator is required.** Close VS Code, right-click its icon ->
"Run as administrator". Its integrated PowerShell terminal inherits
elevation. Reading the Security event log and opening a packet capture
device both fail silently (or with a clear permission error in the log)
without it.

## 3. Running it

```powershell
python main.py
```

Press `q` in the dashboard to quit (or Ctrl+C in the terminal). Shutdown
signals every collector thread to stop and closes the database cleanly.

The dashboard has two live tables (events, alerts) and a stats bar. Logs
also go to `data/soc_tool.log` (rotating, capped at ~15MB total) - check
that file if a collector isn't behaving as expected, it will say why.

## 4. Testing guide - make it actually detect something

Do these in order once the tool is running. Each one should produce a
visible alert in the dashboard within a few seconds.

**File Integrity (should work immediately):**
Edit `data/fim_test_folder/sample_watched_file.txt`, save it. You should
see a `file_hash_changed` alert. Delete the file - `file_deleted` alert.

**Process / PowerShell obfuscation (should work immediately):**
```powershell
powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIAdABlAHMAdAAiAA==
```
This just runs `Write-Host "test"` Base64-encoded - harmless, but the
`-enc` flag itself is exactly what the rule watches for. You should see a
`powershell_encoded_command` alert (high severity).

**Registry persistence (should work immediately):**
```powershell
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v SocToolTest /t REG_SZ /d "C:\test.exe"
```
You should see a `registry_autorun_added` alert. Clean up afterward:
```powershell
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v SocToolTest /f
```

**Failed logon / brute force (needs 5 failed attempts within 60s):**
Lock your screen (Win+L) and deliberately type the wrong password 5 times
within a minute, then log back in correctly. Watch for `brute_force_logon`
(this is also the first real confirmation that `win32evtlog` is reading
your Security log correctly - check `data/soc_tool.log` if nothing
appears, it'll tell you if the channel failed to open).

**Port scan (the capstone test - ties back to your Kali VM):**
From your Kali VM, find your Windows host's IP (`ipconfig` on Windows, or
check your VirtualBox network settings), then:
```bash
nmap -sS <windows-host-ip>
```
Watch the dashboard for `port_scan_detected` while the scan runs. This is
also your confirmation that Npcap + scapy live capture works end-to-end -
if nothing appears, check `data/soc_tool.log` for a permission or
interface error first.

**Anomaly engine:** needs ~15 minutes of quiet baseline before it scores
anything at all (by design - see below). Once warmed up, doing several of
the tests above in quick succession is likely to also trigger a
`statistical_anomaly` alert alongside the specific rule alerts, since it's
a real burst of unusual activity relative to your idle baseline.

## 5. Anomaly engine honesty notes

This is the one component where "make it genuinely intelligent, not fake"
took real iteration - worth understanding before you trust its output:

- **It needs a warm-up period** (`min_baseline_windows`, default 30
  windows x 30s = 15 minutes) before it scores anything. Before that, it's
  silent by design - scoring against an unfit model would be worse than
  saying nothing.
- **During testing, two real bugs were caught and fixed:** first, a
  train/test leakage bug where a freshly-fit model was scored against a
  sample that had been included in its own training data. Second, and more
  fundamentally: plain IsolationForest never learns to flag a spike in a
  feature that was *constant* (always zero) during the baseline - e.g. a
  sudden burst of network events on a machine that generated none during
  warm-up. The fix pairs IsolationForest with a simple per-feature z-score
  guardrail, so both "this combination of counts is unusual" and "this one
  number is way outside anything ever seen" get caught.
- **Expect the occasional borderline flag** near whatever count happened to
  be the highest ever seen in your baseline - that's normal behavior for a
  3-sigma threshold on discrete, low-count data, not a bug. If it's too
  noisy for your taste, raise `PER_FEATURE_ZSCORE_THRESHOLD` in
  `detection/anomaly_engine.py` or lengthen `window_seconds` in
  `config.yaml`.

## 6. Detection rules reference

| Rule ID | MITRE | Severity | Fires on |
|---|---|---|---|
| brute_force_logon | T1110 | high | 5+ failed logons, same account, 60s |
| audit_log_cleared | T1070.001 | critical | Security log cleared |
| registry_autorun_added | T1547.001 | high | New Run/RunOnce entry |
| registry_autorun_modified | T1547.001 | medium | Existing autorun entry changed |
| new_service_installed | T1543.003 | medium | New Windows service (7045) |
| user_added_to_admin_group | T1098 | high | Account added to local admins |
| port_scan_detected | T1046 | high | 10+ unique dest ports, one source IP, 10s |
| powershell_encoded_command | T1059.001 | high | PowerShell with `-enc`/`-EncodedCommand` |
| watched_file_hash_changed | T1565 | high | SHA-256 mismatch on a watched file |
| watched_file_deleted | T1070.004 | medium | Watched file deleted |

Add more by dropping a new rule into any file in `detection/rules/` - no
code changes needed. See the existing files for the schema (`match`,
`match_contains`, `type: simple | threshold | threshold_unique`).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `PermissionError` opening Event Log / network interface | Run VS Code / PowerShell as Administrator |
| `import win32evtlog` fails | `python venv\Scripts\pywin32_postinstall.py -install` |
| Network collector logs an OSError on startup | Confirm Npcap is installed with WinPcap-compatible mode |
| No events at all in the dashboard | Check `data/soc_tool.log` - each collector logs clearly on failure |
| Anomaly engine never fires | Expected for the first ~15 minutes - it's warming up |
| PowerShell won't run `venv\Scripts\Activate.ps1` | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |

## 8. Known scope limitations (honest, on purpose)

- Event ID 4688 (process creation via Windows auditing) is mapped but
  requires "Audit Process Creation" to be enabled via Group Policy/`auditpol`
  first - it's off by default on most Windows installs. The process
  collector's own psutil-based monitoring doesn't need this and works
  out of the box.
- Registry monitoring covers Run/RunOnce only (the highest-value, most
  common persistence locations) - not the full registry.
- Port scan detection is TCP SYN-based only; doesn't cover UDP or slow/
  low-and-slow scans spread beyond the configured window.
- The anomaly engine's feature set is 6 simple counts - genuinely useful,
  not a substitute for a production ML pipeline with much more data.
#   V e s p e r S O C  
 