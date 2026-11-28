# BC's Blackout security policy
Please report vulnerabilities privately using GitHub private vulnerability reporting if enabled, or request a private contact through the repository without posting personal data, credentials, exploit details, or private files publicly. Do not include live identity information in issues or pull requests.

The optional vault protects the identity/request state, newly generated drafts and migrated metadata at rest. It is not a complete security audit or a substitute for a trusted operating system, private account, disk encryption, and safe mailbox practices. See THREAT_MODEL.md and the vault guide before enabling. Older versions of the CLI do not support the encrypted state format; do not downgrade against a vaulted application directory.

The MCP server is public-directory-only by default. Private workflow opt-in is a deliberate startup configuration for non-vault users; it can disclose private material to a client and is not appropriate for untrusted/cloud AI clients. MCP sending is disabled. Report suspected unauthorized sending or disclosure promptly.
