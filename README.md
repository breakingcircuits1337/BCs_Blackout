<p align="center">
  <img src="./blackout-mark.svg" alt="BC’s Blackout — Breaking Circuits mechanical griffin shield" width="200">
</p>

<h1 align="center">BC's Blackout</h1>
<p align="center"><strong>BREAKING CIRCUITS</strong><br>Discover. Defend. Reclaim.</p>
<p align="center">Open-source, local-first personal privacy defense.<br>Human controlled. Evidence first. No mandatory account or subscription.</p>

<p align="center">
  <a href="https://github.com/breakingcircuits1337/BCs_Blackout/actions/workflows/tests.yml">Tests</a> ·
  <a href="https://github.com/breakingcircuits1337/BCs_Blackout/actions/workflows/security.yml">Security checks</a> ·
  <a href="https://github.com/breakingcircuits1337/BCs_Blackout/releases">Releases</a> ·
  <a href="LICENSE">MIT license</a>
</p>

## Your data. Your decisions.

BC's Blackout is a privacy operations center for individuals investigating their own exposure to data brokers, preparing privacy requests, tracking responses, documenting removal checks and escalating unresolved cases. It brings the workflow into one local desktop application and a browser-based, read-only dashboard.

Blackout is not a guarantee of deletion, an automated people-search service, legal advice, or a substitute for independent evidence. Its tools help you decide where to act and keep a record of what you actually verified.

## Capabilities

| Capability | What it does |
|---|---|
| Broker intelligence | Bundled public registry, reviewed classifications and privacy channels, tentative risk triage |
| Relationship graph | Explore observed shared domains and source-backed affiliations; no inferred data transfers |
| Offline exposure discovery | Review user-provided own-data evidence, locally; record suspected exposure with explicit review |
| Privacy requests | Prepare targeted deletion and opt-out letters; manually submit or approve bounded CLI SMTP batches |
| Operations Center | Exposure analytics, broker filters, request tracking, evidence history and review queues |
| CPEMS | Continuous Personal Exposure Monitoring System: registry diffs, recheck reminders, tracker deadline and freshness alerts |
| Encrypted vault | Optional AES-256-GCM authenticated state, new drafts and migrated exposure/monitoring metadata |
| Recovery | Authenticated recovery snapshots and restore into a new directory |
| Regulatory evidence | Human-reviewed complaint draft, attachments and SHA-256 integrity manifest; no automatic filing |
| Native desktop | Windows, Linux and macOS packaging; graphical setup, vault, monitoring and investigation |

## Get started

**Desktop:** when an approved public release is available, download the matching platform artifact from [Releases](https://github.com/breakingcircuits1337/BCs_Blackout/releases). Verify SHA256SUMS before installing. Packages are unsigned unless explicitly marked otherwise; do not disable system protections. Until then, run from source or review CI artifacts from a trusted build.

Clone or download the **whole repository** (the companion uses bundled resources).

    python -m pip install -r requirements-vault.txt
    python desktop_app.py

On Linux, Tkinter may require the distribution's python3-tk package. The legacy CLI supports Python 3.8+; the desktop package build uses Python 3.12. Use a supported current Python release for new installations.

1. Select **Unlock / start session** and configure your own identity. Setup imports the bundled directory offline.
2. Enable the vault using a unique passphrase; protect a backup and migrate existing metadata if prompted.
3. Open the Operations Center, inspect a broker, and review your own evidence before acting.
4. Prepare a targeted request; review and send it manually. Record submission only after you actually submit.
5. Run CPEMS periodically, manually verify removals, and prepare reviewed evidence if escalation is appropriate.

See [the user guide](docs/BLACKOUT_QUICKSTART.md), [legacy CLI reference](docs/LEGACY_CLI.md) and [full technical guide](docs/privacy-defense.md).

## Command-line workflows

The original CLI entry points, FDB_HOME setting, default data directory and encrypted file formats are deliberately preserved for compatibility. The GitHub repository URL is also unchanged.

    python fuck_data_brokers.py --help
    python privacy_defense.py --help
    python privacy_defense.py dashboard
    python privacy_defense.py monitor run
    python privacy_defense.py monitor status
    python privacy_defense.py complaint list

Vault users must unlock before accessing protected data. Scheduled desktop checks run only while open and unlocked. The core has no mandatory external AI service. Default MCP exposes only the public bundled directory; MCP cannot send mail or unlock vault data. Trusted unvaulted users can explicitly opt into legacy private MCP workflows; those can disclose personal information to the client.

## Privacy by design — and its limits

- Local storage by default; no mandatory cloud account, analytics or telemetry.
- No personal search is submitted by the discovery engine. External evidence collection, registry refreshes, email and manual broker forms have their own disclosure risks.
- Vault mode encrypts identity state, new drafts and migrated metadata; unvaulted records and explicit plaintext exports are not encrypted by the application.
- Vault migration is not secure erasure. Backups, swap, filesystem history, browser/mailbox copies and an unlocked machine remain risks.
- No guarantee of removal, completeness of broker coverage, request receipt or legal compliance. Registry membership is not proof of personal exposure.
- Sending requires local human approval; complaint submission and form completion are manual. A request may disclose information to a broker that did not already hold it.

Read [Privacy](PRIVACY.md), [Security](SECURITY.md) and the [threat model](THREAT_MODEL.md) before use.

## Architecture

    Public broker directory + reviewed intelligence
                       |
           Offline investigation / graph
                       |
          Human-reviewed exposure and requests
                       |
           Operations Center + CPEMS
                       |
         Manual verification / regulatory review
                       |
          Optional authenticated local vault
                       |
              Encrypted recovery snapshot

The existing CLI handles request drafting and manual mail workflows. The desktop delegates to the same engines; the browser dashboard binds to loopback, is read-only, and uses a private route and restrictive CSP.

## Release integrity

CI runs regression tests across Linux, Windows and macOS, builds portable desktop packages and a per-user Windows installer, audits Python dependencies, runs static analysis and generates dependency SBOMs and SHA-256 checksums. Native binaries are not independently audited or signed by this workflow. The version-tag workflow prepares a **draft** release only after its checks pass; a maintainer reviews and publishes it separately.

See [release process](docs/RELEASE_PROCESS.md) and [v1.0.0 release notes](docs/RELEASE_NOTES.md).

## License, history and contributions

MIT-licensed software. BC's Blackout builds on the original [f*ck_data_brokers.py project](https://databrokers.dev/) ([source](https://github.com/gary23w/f-ck_data_brokers)) and its contributors; original copyright and license are retained. The earlier README and project history remain in Git. The product name and mechanical griffin identify the Breaking Circuits project; the software license does not imply endorsement by a regulator, data broker or other organisation.

Contributions are welcome. Never submit personal data, real correspondence, private evidence, credentials or vault files. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
