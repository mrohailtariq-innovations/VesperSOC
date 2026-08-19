# Security Policy

## Scope

Whisper Swap is intended for monitoring and auditing Windows systems that the operator owns or is explicitly authorized to administer. It is not designed for credential theft, unauthorized access, covert surveillance, evasion, malware deployment, or data exfiltration.

## Reporting a vulnerability

Please do not disclose sensitive vulnerability details in a public issue. Contact the project maintainer through the verified contact channel configured for the repository, or open a private GitHub security advisory when repository access permits. Include the affected version or commit, reproduction steps that do not expose secrets, impact, and a proposed mitigation if known.

## Secrets and privacy

Never commit API keys, passwords, tokens, private keys, raw private logs, or generated local databases. OpenRouter analysis is disabled by default and must use an environment variable. Local telemetry remains local unless the user explicitly enables the optional AI assistant; the client redacts sensitive fields and sends minimized structured metadata.

## Safe operation

Run the tool only on authorized hosts. Administrator elevation may be required for Security Event Log access and packet capture; the tool must not silently elevate. Review alerts before taking action, and use reversible, user-approved remediation outside the monitoring pipeline.
