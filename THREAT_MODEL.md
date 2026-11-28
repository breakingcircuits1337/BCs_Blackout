# BC's Blackout threat model

## Assets and trust boundary

The legacy state holds a profile, request text, broker contacts, learned phrases and replies. Generated HTML and email drafts contain identifiers. Exposure and monitoring databases retain broker IDs, evidence hostnames, event times, request references and alerts. Treat all as sensitive. The app runs under a trusted local user account. Broker registry data and reply text are untrusted inputs; the MCP client is a separate disclosure boundary.

## Controls

- Optional state and generated outbox encryption uses AES-256-GCM from the cryptography library, scrypt with a random 128-bit salt (N=131072, r=8, p=1), and a fresh 96-bit random nonce per write. State and named draft contexts use separate authenticated data. Wrong passphrases or modified ciphertext fail closed. The key is held only for the local process session, then references are cleared.
- Atomic private writes use unique temporary files, restrictive creation modes, file sync and replacement. Cooperating CLI/MCP writers use an OS-managed exclusive lock; no stale PID lockfile removal is needed. Reject obvious symlink/nonregular destinations. This is not a sandbox against a malicious local process racing filesystem operations. Use a private application directory.
- Default MCP provides only bundled public directory information. Explicit private workflow startup opt-in is unavailable in vault mode. MCP cannot send mail. The human CLI requires interactive sending approval and caps the total per send batch at 100, including follow-ups. Mail credentials remain entered at a prompt or provided by the existing environment mechanism; they are not persisted by this app. Environment variables may be visible to privileged/local processes.
- The loopback dashboard is read-only and retains its nonce-based CSP and private route. Unlock happens in the terminal, not over HTTP. Stop the dashboard to end its unlocked session.

## Limits

Existing plaintext copies, backups, filesystem journals, browser caches, mail providers, shell history, crash dumps and swap are outside the vault. Migration is not secure erasure. Vault mode encrypts the logical exposure and monitoring stores after migration; unvaulted stores, filesystem names and file sizes remain visible. Use full disk encryption, a private OS account and protected backups. Python cannot promise memory zeroization. Local malware, administrators, rollback of an authenticated older snapshot, malicious dependency updates, and an unlocked machine are outside this threat model. SMTP acceptance does not prove delivery; after an interrupted send verify your mailbox before retrying. IMAP reply authenticity, full per-action MCP permissions for legacy opt-in, OS keychain integration, native binary inventory, and an independent security audit remain future work.

- Metadata snapshots use distinct authenticated contexts per store, fixed schema reconstruction in memory, cooperating per-store writer locks, bounded data and atomic publication. Recovery snapshots authenticate state, metadata and encrypted drafts together; restore only to a new directory. A rollback to an older valid snapshot, old plaintext copies, swap and filesystem journals remain outside the protection boundary.
