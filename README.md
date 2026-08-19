# Whisper Swap

<p align="center"><img src="docs/whisperswap-logo.png" alt="Whisper Swap shield logo" width="180"></p>

**Whisper Swap** is an open-source, single-host Windows security monitoring and auditing tool. It collects real local telemetry, normalizes it into a shared event pipeline, evaluates explainable detection rules, persists evidence locally, calculates a deterministic operational risk score, and presents the result through a command-line interface and live Textual dashboard.

The repository is named **VesperSOC**. The product deliberately avoids fake dashboards and synthetic alerts: when a telemetry source cannot be accessed because the operating system, dependency, driver, or permission is unavailable, the tool reports that limitation instead of inventing a zero or a success state.

> **Authorized defensive use only.** Run Whisper Swap only on systems you own or are explicitly authorized to administer. It does not provide credential theft, unauthorized access, stealth persistence, evasion, covert surveillance, or destructive remediation.

## Current capabilities

| Capability | Current implementation | Availability |
|---|---|---|
| Windows Event Log monitoring | Security, System, Application, and PowerShell channels with selected high-value event normalization | Windows; Security access may require elevation |
| Process monitoring | Real `psutil` process snapshot diffing with name, executable, user, command line, and PID fields | Cross-platform; some fields require permission |
| Network visibility | Real Scapy/Npcap TCP packet capture with source/destination addresses, ports, flags, and SYN telemetry | Windows with Npcap and capture permission |
| Persistence monitoring | Real Run/RunOnce registry snapshot diffing | Windows |
| File integrity | Real watchdog filesystem events with baseline hashing | Cross-platform; watch paths are configurable |
| Detection | YAML rules with exact matching, substring matching, thresholds, unique thresholds, MITRE mappings, evidence, suppression, and guidance | Local and deterministic |
| Anomaly analysis | Optional IsolationForest plus per-feature guardrail after a real baseline warm-up | Local; secondary signal only |
| Alerting | Cooldown/deduplication, local SQLite persistence, lifecycle status, desktop notifications, risk contribution | Local |
| Auditing | Read-only system, permission, resource, Event Log, and firewall checks with persisted findings | Best coverage on Windows |
| Reporting | JSON, CSV, TXT, and HTML reports from the same EventStore used by the dashboard | Local |
| AI assistant | Optional OpenRouter explanation/summarization with redaction and rate limits | Disabled by default; requires user configuration |

## Architecture

Whisper Swap retains the useful existing pipeline and adds explicit boundaries around configuration, health, persistence, and reporting.

```text
Windows APIs / psutil / Npcap / watchdog
                  |
              Collectors
                  |
          Normalized EventBus
                  |
        Local SQLite EventStore
                  |
       Rules + correlation + anomaly signal
                  |
        Alert Manager + Risk Engine
                  |
       CLI / Textual dashboard / Reports
                  |
       Optional, minimized AI explanation
```

The EventStore is authoritative. The CLI, dashboard, audit commands, and report generator read the same local database, so they cannot silently diverge into separate fake data pipelines. SQLite uses WAL mode and additive schema migration for existing databases. The bounded event bus applies backpressure by dropping the oldest event when full and surfaces the dropped count in the live dashboard.

## Requirements and Windows compatibility

Use Python 3.10 or newer. The core tests and file/process logic can run on Linux or macOS, but the following features require Windows-specific validation:

| Feature | Windows dependency or condition |
|---|---|
| Security/System Event Log | `pywin32`, existing channels, and appropriate access; `SeSecurityPrivilege` may be required |
| Run/RunOnce registry monitoring | Windows `winreg` and readable keys |
| Live packet capture | Npcap, a valid interface, Scapy, and capture permission |
| Full process metadata | `psutil` plus the permissions allowed by the host |
| Firewall audit | Windows `netsh advfirewall` |

The project does not claim that sandbox execution proves Windows-only integration. The repository README and `docs/ARCHITECTURE_ASSESSMENT.md` maintain an explicit distinction between cross-platform tests and final host validation.

## Installation

On an authorized Windows host, create a virtual environment and install the declared dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Install Npcap separately if live network monitoring is needed. If `win32evtlog` imports correctly but the post-install step is required in your environment, run the pywin32 post-install script from the active environment. Do not run the application as administrator by default; elevate only when the required telemetry source and the user's security policy justify it.

On a non-Windows development machine, the cross-platform tests can be run after installing the requirements other than `pywin32`. Windows-only collectors must remain marked unavailable or degraded rather than being treated as empty data sources.

## CLI usage

Running `python main.py` opens the live Textual dashboard. The installed executable name can be `whisperswap` when packaging the project for release.

| Command | Purpose |
|---|---|
| `python main.py start` | Start live monitoring and the dashboard |
| `python main.py monitor` | Alias for `start` |
| `python main.py audit` | Ask for confirmation and run a read-only local security audit |
| `python main.py audit --yes` | Run the audit without the interactive confirmation prompt |
| `python main.py status` | Show stored event/alert counts and derived risk |
| `python main.py alerts` | List persisted alerts and lifecycle status |
| `python main.py alerts --status investigating` | Filter alerts by lifecycle status |
| `python main.py alerts --set-status ALERT_ID investigating` | Update an alert for investigation |
| `python main.py events` | List recent normalized events |
| `python main.py network` | List persisted network events |
| `python main.py processes` | List persisted process events |
| `python main.py report --output data/report.json --format json` | Generate a local report |
| `python main.py doctor` | Check runtime, dependencies, storage, permissions, and AI readiness |
| `python main.py config` | Show validated configuration without secrets |
| `python main.py stop` | Explain foreground-monitor shutdown behavior |

The live dashboard supports quitting with `q` and exporting visible alerts with `e`. Its health bar distinguishes a running collector from a failed or unavailable source. Its risk display is derived from active persisted alerts; it is not a hardcoded security grade.

## Detection and risk model

Detection rules live under `detection/rules/` and use a structured YAML schema. A rule can match exact fields, require substrings, count events in a sliding window, or count unique values in that window. Rules are loaded with `yaml.safe_load`; they are never executed as Python code. Each alert preserves the triggering event, evidence, source, rule, optional MITRE mapping, confidence, affected entity fields, and defensive recommendation.

The risk engine is an operational prioritization score, not a claim that the host is compromised. Active alerts contribute according to their configured severity and confidence. Resolved and false-positive alerts do not contribute. The dashboard and reports show the score and a textual explanation of the findings that changed it.

False-positive controls are visible in `config/config.yaml`. Operators can suppress rule IDs, trust specific process names or paths, and trust configured IP addresses. These settings are local and explicit; they are not silently applied by the application.

## Configuration

The default configuration is `config/config.yaml`. The loader validates the configuration, resolves relative paths against the repository directory, creates runtime directories as needed, and fails with a concise error for invalid YAML or unsupported values. The main sections are:

| Section | Purpose |
|---|---|
| `collectors` | Enable/disable real telemetry sources and set polling or capture options |
| `detection` | Rule directory, thresholds, and alert cooldown |
| `alerting` | Notification threshold, suppression, and allowlists |
| `storage` | Local retention policy |
| `anomaly_engine` | Real baseline warm-up and retraining settings |
| `ai` | Opt-in provider, model, privacy, token, and rate-limit settings |
| `project` | Branding and optional verified profile URLs |

## Optional OpenRouter analysis

AI analysis is disabled by default and is never required for collection, detection, risk scoring, or reporting. If the user explicitly enables it, set `OPENROUTER_API_KEY` in the process environment; do not put the key in YAML or commit it to GitHub. `.env.example` documents the variable name without containing a secret.

The client sends minimized structured metadata and redacts fields whose names indicate passwords, secrets, tokens, API keys, private keys, credentials, or authorization values. Raw event text is not sent by default. The local rate limiter enforces requests per minute, requests per hour, a daily request limit, a maximum token budget per request, and an optional cooldown. When a limit or API failure occurs, the local monitoring pipeline continues and the user receives a clear local error.

## Permissions and privacy

Whisper Swap follows least privilege. It does not silently elevate. On Windows, Security Event Log access and packet capture may require administrator rights or a configured privilege. The `doctor` command and dashboard health state expose this limitation. Local telemetry, SQLite records, reports, logs, and configuration remain on the machine by default. The only external communication in the current implementation is an explicitly enabled OpenRouter request, and that request is documented and minimized.

## Testing and validation

Run the test suite with:

```powershell
python -m pytest -q
```

The current cross-platform suite covers event bus and SQLite behavior, rule matching, thresholds, anomaly warm-up, file-integrity events, process diffs, packet parsing, alert cooldowns, resilience, configuration, risk scoring, reports, privacy redaction, and rate limiting. The latest sandbox run passes **44 tests** with one non-fatal Scapy deprecation warning.

A Windows release candidate still needs final host validation for opening Security/Event Log channels, reading registry keys, capturing from the intended Npcap interface, and observing real events. Those checks cannot be honestly proven from a Linux sandbox. Use `doctor`, the configured logs, and the audit/monitor commands to record the result on the authorized Windows host.

## Open-source files and release preparation

The repository includes `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `.env.example`, and a hardened `.gitignore`. Before creating a GitHub release, run the full tests from a clean Windows environment, validate the Npcap and Event Log paths, review generated reports for secrets, build a tested portable package or installer, and attach checksums and documentation. Do not describe an installer as production-ready until it has been tested on the supported Windows versions.

## Branding and developer credit

The interface identifies the developer as **@developed by M.Rohail_Innovations**. LinkedIn and GitHub profile URLs are intentionally blank until verified URLs are supplied; the project does not invent profile links.

## Known limitations and next improvements

The current implementation remains intentionally single-host and local. Event Log ingestion uses polling and a selected high-value Event ID set rather than a full ETW or Windows Eventing subscription layer. Network monitoring is TCP packet based and does not yet provide a complete durable connection table with process association or full DNS telemetry. Registry monitoring focuses on Run/RunOnce keys. Process collection is polling-based and does not yet provide guaranteed kernel-level lifecycle telemetry, code-signature verification, or a complete parent/child graph.

The next technically justified improvements are Windows-host integration tests, event-source status callbacks from each collector, deeper native event subscriptions where they improve reliability, a tested packaging workflow, Sigma rule import, optional Sysmon enrichment, and an authenticated loopback-only web dashboard that consumes the same EventStore. None of those items is represented as completed functionality in the current release.

## License

Whisper Swap is released under the MIT License. See [LICENSE](LICENSE), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md).
