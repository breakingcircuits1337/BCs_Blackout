# Privacy notice — BC's Blackout

This describes the repository's application design, not a promise about the practices of GitHub, email providers, operating systems, regulators or brokers.

## Local processing

Blackout stores the identity profile, request text and replies, local directory overrides, exposure metadata, alert history, drafts and user-approved evidence packages in the local application directory. It does not require a Breaking Circuits account or send this information to a Breaking Circuits backend. The desktop and dashboard do not include application telemetry or external analytics. The dashboard is a local read-only loopback service; anyone who can access its private URL during an unlocked session may see its contents.

Optional vault mode uses authenticated encryption for state, newly generated drafts and evidence packages, and existing exposure/monitoring records after migration. Standard mode is plaintext. The application does not guarantee secure erasure, prevent rollback to a valid earlier snapshot, or protect against malware or administrators on the local machine.

## External activity

The legacy registry refresh downloads public registry data; network providers may see the connection. If you use SMTP/IMAP, your selected provider receives credentials via TLS and handles mail. Sending requires local interactive approval; manual forms, third-party websites and complaint submissions disclose information directly to their operators. A recipient may not previously have held your data. Check each destination and submit only necessary information. Offline discovery never sends personal searches. MCP default mode exposes only bundled public data; private legacy opt-in is unavailable in vault mode and can disclose information to an external AI client.

## Retention, control and deletion

Your data remains until you delete it or change it through supported workflows; no remote account is needed to remove it. Close the app before deleting local files. Uninstall preserves the data directory. Manual exports, backups, browser caches, email and regulator records may remain separately. Deletion is not secure erasure. Use a private OS account and disk encryption. You are responsible for obtaining and processing only your own or lawfully authorized evidence.

Do not post personal information in public issues. Report security concerns using the [security policy](SECURITY.md).
