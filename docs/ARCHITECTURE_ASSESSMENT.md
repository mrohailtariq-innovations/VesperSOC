# Whisper Swap / VesperSOC Architecture Assessment

## Baseline inspected

The repository is a small, single-process Python application with one initial commit and 34 tracked files. It currently contains four collector areas, a bounded in-process event bus, SQLite persistence, YAML-defined deterministic rules, an optional IsolationForest-based anomaly engine, a minimal desktop notifier, and a Textual terminal dashboard.

The current implementation already avoids simulated production telemetry. It uses `win32evtlog` for selected Windows Event Log channels, Scapy/Npcap for live TCP packet capture, `psutil` for process snapshots, `winreg` for selected Run/RunOnce keys, and `watchdog` for file-integrity events. Cross-platform pure logic is tested, while Windows-only APIs and live packet capture still require validation on an actual Windows host.

## Existing functionality to preserve

| Area | Current implementation | Preservation decision |
|---|---|---|
| Event transport | Thread-safe bounded `queue.Queue` with oldest-event backpressure | Preserve and add health/telemetry metadata |
| Storage | SQLite `events` and `alerts` tables with timestamp/source indexes | Preserve, extend schema compatibly for alert lifecycle, evidence, and findings |
| Event Log | Polling of Security/System with selected IDs and startup baseline | Preserve parser and add broader channel/status visibility |
| Process monitoring | `psutil` snapshot diff for process starts | Preserve and enrich process metadata where permissions permit |
| Registry persistence | Run/RunOnce snapshot diff | Preserve, split from process collector when practical, add safe availability states |
| Network monitoring | Scapy/Npcap TCP packet parsing and SYN detection | Preserve, document admin/Npcap dependency, expose unavailable state instead of silence |
| File integrity | Watchdog events plus SHA-256 baseline comparison | Preserve as optional configured collector |
| Detection | YAML rules with exact/contains/threshold/unique-threshold matching | Preserve the safe structured rule model and add evidence/recommendation fields |
| Alerting | Deduplication/cooldown, SQLite persistence, optional desktop notification | Preserve and add alert status, confidence, risk contribution, and suppression controls |
| Anomaly detection | Real warm-up, IsolationForest plus per-feature z-score guardrail | Preserve as optional secondary signal, never as authoritative detection |
| TUI | Shared EventStore polling, alert details, health line, CSV export | Preserve core view and extend command-oriented CLI around the same data source |

## Important current limitations

The current entry point only supports `python main.py`; it does not expose the requested audit, status, alerts, events, network, processes, report, config, doctor, or stop command model. The application has no validated configuration loader, no formal collector status model, and no user-facing distinction between unavailable telemetry and zero activity. The process collector does not retain parent PID, start time, process hash, signature state, or termination events, and it combines process and registry responsibilities in one polling loop. The Event Log collector covers a narrow Event ID list and uses polling rather than a subscription mechanism. The network collector is packet-capture-centric and does not provide a stable connection table with process association.

The persistence model does not support alert lifecycle states, suppression/allowlisting, risk history, audit findings, or retention enforcement. Alert records lack confidence, category, affected user/process/address, evidence, recommended action, and a risk contribution. The rule engine creates a generic description and only records the triggering event type/source rather than preserving structured evidence. The dashboard is useful but minimal: it does not provide command dispatch, filtering/search/sorting, audit mode, status/doctor mode, or a shared report API.

There is no OpenRouter integration, no privacy redaction layer, no rate limiter, no `.env.example`, and no AI opt-in configuration. The repository also lacks the requested open-source quality documents (`LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, and `CHANGELOG.md`) and has no release/build workflow. The existing README contains valuable honesty notes but includes a stale product name and an incomplete final line.

## Security and reliability risks to address

The configuration is loaded directly with `yaml.safe_load` but is not schema-validated, so malformed or incomplete configuration can fail with low-context `KeyError` exceptions. Relative paths are resolved against the source directory in `main.py` but the UI export path uses the current working directory, which can split runtime data across locations. SQLite commits every event independently, which is reliable but potentially expensive under packet bursts. The event bus tracks dropped events but the dashboard does not expose the count. Collector failures are logged, but there is no structured collector status registry or explicit `Telemetry unavailable` state for the user.

No destructive remediation will be added. External AI requests will be opt-in, minimized, redacted, rate-limited, and independent from local collection/detection. All rule evaluation will remain structured and free of `eval`/`exec`; subprocess calls, if needed for diagnostics, will use argument lists and explicit timeouts.

## Target architecture

The implementation will evolve toward these layers without blindly rewriting the working core:

1. **CLI/application layer**: command parser for `start`, `monitor`, `audit`, `status`, `alerts`, `events`, `network`, `processes`, `report`, `config`, and `doctor`, with the existing TUI retained for live monitoring.
2. **Configuration and diagnostics**: validated YAML configuration, environment-backed secrets, path normalization, permission and dependency checks, and structured component status.
3. **Telemetry layer**: independently managed collectors that publish normalized events and expose availability/error status. Windows-only features degrade clearly when unavailable.
4. **Normalization and detection**: stable event schema, explainable YAML rules, evidence snapshots, optional correlation and anomaly signals.
5. **Risk and alert management**: deterministic severity/risk contribution calculation, lifecycle status, suppression/allowlist checks, deduplication, persistence, and optional notifications.
6. **Storage/reporting**: SQLite migrations/retention plus JSON/CSV/TXT/HTML reports using the same authoritative data.
7. **Optional AI assistant**: privacy filter and OpenRouter client with environment-only secrets, configurable request/minute/hour/day/token limits, cooldown, and fail-open local operation.

## Implementation scope for this iteration

The first implementation pass will focus on the highest-value foundation that can be made real and testable from this repository: validated configuration and diagnostics; a stable component status model; expanded storage for alert lifecycle/risk/evidence; explainable detections with suppression and guidance; CLI commands for status/audit/events/alerts/report/doctor; and robust graceful degradation. Windows-specific collectors will be improved without fabricating telemetry, while Windows-only integration tests will be marked clearly and kept separate from cross-platform tests. The TUI and existing pure tests will remain compatible wherever possible.

Features that require a real Windows host or additional user-provided profile URLs will be documented as validation steps rather than falsely claimed as completed. The developer credit will use the provided name and configurable blank profile URLs until the user supplies actual LinkedIn/GitHub profile links.
