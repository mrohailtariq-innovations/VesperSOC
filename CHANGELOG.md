# Changelog

## Unreleased — 2026-08-20

### Added

- Validated configuration loading with path normalization and actionable errors.
- `whisperswap` CLI commands for monitoring, audit, status, alerts, events, network, processes, report, doctor, config, and stop guidance.
- Read-only local audit checks with persisted evidence-backed findings.
- Alert lifecycle states, evidence, confidence, affected entities, recommendations, and deterministic risk contributions in SQLite.
- Risk history and JSON/CSV/TXT/HTML report generation from the authoritative local store.
- Explicit component health states so Windows-only telemetry is shown as unavailable or degraded rather than presented as zero activity.
- Optional OpenRouter analysis with environment-only secrets, sensitive-field redaction, and request/minute, hourly, daily, token, and cooldown controls.
- Public repository governance files and expanded `.gitignore` protections.

### Changed

- Extended the existing structured YAML rule engine with suppression, trusted process/IP controls, evidence preservation, confidence, and guidance.
- Updated the dashboard to show derived risk and event-bus drops while preserving the existing alert detail/export workflow.
- Kept existing collectors and tests intact; Windows-only behavior remains explicitly dependent on Windows APIs, permissions, and Npcap.

### Validation

- 44 tests pass in the cross-platform sandbox. Windows Event Log, registry, and live Npcap capture still require validation on an authorized Windows host.
