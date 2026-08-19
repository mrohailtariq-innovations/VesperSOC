# Contributing to Whisper Swap

Thank you for helping improve Whisper Swap, an open-source defensive monitoring tool. Contributions should preserve the project's privacy-first and authorized-use boundaries.

## Development setup

Use Python 3.10 or newer. On Windows, create a virtual environment, install `requirements.txt`, and install Npcap separately if live packet capture is required. On non-Windows systems, install the cross-platform dependencies for unit testing; Windows-only collectors must remain clearly marked as unavailable outside Windows.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -q
```

## Engineering expectations

New telemetry must come from a documented, legitimate local source. Do not add generated events, random values, fake alerts, or hardcoded dashboard metrics. Every collector should fail independently, report its availability, and avoid requiring administrator privileges when a reduced-functionality path is possible.

Detection rules must be explainable and should include evidence, rationale, defensive recommendations, and a technically justified MITRE ATT&CK mapping where applicable. Do not use `eval`, `exec`, shell strings, destructive remediation, credential collection, stealth persistence, or covert exfiltration.

Changes that affect configuration, storage, or output formats should include migration-safe behavior and tests. Keep external AI optional; never commit API keys or send raw private telemetry unnecessarily.

## Pull requests

A pull request should describe the problem, affected telemetry source, permissions required, security impact, tests run, Windows-specific validation performed, and any known limitations. Please keep commits focused and update the README or changelog when user-facing behavior changes.
