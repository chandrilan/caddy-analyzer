# Security and privacy

## Reporting a vulnerability

Please do not publish exploit details or sensitive log samples in a public issue. Contact the repository owner privately through GitHub's security reporting feature when it is enabled. If private reporting is unavailable, request a private contact channel without including exploit payloads or personal data.

## Sensitive data

Caddy access logs may contain client IP addresses, request paths, usernames, hostnames, and user-agent strings. Treat source logs and all derived reports as sensitive.

- Never commit production logs, CSV/JSONL exports, HTML reports, threat databases, or generated blocklists.
- Store threat databases and exports on access-controlled storage.
- The application writes generated sensitive files with owner-only permissions (0600) on Unix-like systems. This is defense in depth, not a substitute for filesystem access controls, encrypted storage, or secure backups.
- Review generated firewall blocklists before applying them. Detection is heuristic and can flag legitimate clients.
- The self-test report is designed to omit request-level identifiers; inspect it before sharing.

## Scope

The application is intended for local analysis of logs the operator is authorized to access. It does not transmit log contents to a remote service.
