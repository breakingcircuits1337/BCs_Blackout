# BC's Blackout — technical guide

The original CLI remains unchanged. This companion uses only the Python standard library and reads the existing registry and request state without modifying them. It requires the full repository (including brokers.json).

## A. Dashboard

Run:

    python privacy_defense.py dashboard

Open the private loopback URL printed in the terminal. Stop with Ctrl+C. The dashboard is read-only, uses bundled local graph assets and no external assets, does not display the identity profile or request bodies, and does not send or approve mail. It shows broker classifications, exposure states, request deadlines and relationship evidence. Do not expose the server through a tunnel or reverse proxy. Anyone with local access and the private URL can view it.

## B. Broker intelligence

    python privacy_defense.py intelligence --search people
    python privacy_defense.py intelligence --priority critical

Name-based classifications are low-confidence leads, not verified assessments. Unknown is not low risk. Registry entries are not evidence that a broker holds your data. Platforms are separate. Review classifications before taking action.

## C. Relationship graph

    python privacy_defense.py graph

JSON nodes and typed edges connect broker IDs to exact website, privacy-page and email hosts. Shared hosts are associations, not evidence of shared ownership or data exchange. The dashboard includes an interactive, offline SVG explorer as well as the original static tables. Search broker names, IDs or domains; select a result to explore one or two hops; filter edge types and confidence; click a node or its keyboard-accessible neighbor button to recenter. Back and Reset restore navigation. Zoom and scroll pan the canvas. Each view is capped at 60 nodes; refine filters when truncated. Parallel edges are visually grouped, with individual directions, sources and confidence preserved in the evidence table. Reviewed links are supplied metadata, not independently verified findings. JSON can still be imported into other local visualization tools.

Optionally supply a local, reviewed public metadata JSON file:

    python privacy_defense.py --review-file reviewed.json graph

Shape (IDs are illustrative; use real IDs from intelligence output):

    {
      "classifications": {
        "example-id": {
          "category": "people-search",
          "priority": "critical",
          "source_url": "https://example.org/public-disclosure"
        }
      },
      "relationships": [
        {
          "from": "example-id",
          "to": "other-id",
          "kind": "parent_of",
          "confidence": "high",
          "source_url": "https://example.org/public-disclosure"
        }
      ]
    }

Supported relationship types: parent_of, affiliate_of, data_provider_to. Confidence is low, medium or high. The tool validates structure and HTTPS URL syntax, not the truth of the source. Review sources manually. Never put private data in the public metadata file.

## D. Exposure discovery

First identify a broker ID using intelligence. Search for your own listing manually, using an authorized service or public listing. The tool does not submit your identity to a search engine or broker, scrape listings, bypass access controls or fetch evidence URLs.

    python privacy_defense.py record example-id suspected --type search_result
    python privacy_defense.py record example-id confirmed --type public_listing --confirm
    python privacy_defense.py record example-id removal_requested --type public_listing --confirm
    python privacy_defense.py record example-id reported_removed --type broker_response --confirm
    python privacy_defense.py record example-id verified_removed --type manual_recheck --confirm
    python privacy_defense.py exposures

The evidence URL is prompted for without normal terminal echo; only its host is saved. Use a private terminal. Confirm only evidence about your own data. Verified removal means a previously confirmed listing is no longer visible on manual review, not that every copy was deleted. Reappearance can be recorded after reported or verified removal. Dismiss false positives. Legacy request records are kept separate from exposure claims.

The separate privacy_exposure.sqlite3 database lives under FDB_HOME or the existing application home. It records broker IDs, status transitions, evidence type, host and timestamp, not full evidence URLs or personal identifiers. Vault mode encrypts exposure and monitoring metadata after explicit migration; unvaulted mode remains plaintext. Use OS disk encryption and a private account. Broker IDs and hosts can still be sensitive. Removing the database deletes this companion's exposure history. The original app's files are not changed.

## Tests

    python -m unittest test_privacy_defense -v
    python -m unittest -v

The first release intentionally avoids auto-discovery network requests, automatic emails, an AI dependency, fabricated ownership information, or a misleading privacy score. Existing CLI sending security is not changed by this companion.

Graph logic tests (optional for local development; no runtime Node.js dependency):

    node --test test_privacy_graph.js


## Source-backed broker intelligence

The bundled broker_intelligence.json catalog contains a small, manually sourced seed set, not a comprehensive classification of the registry. Each entry is bound to a registry ID and normalized legal name, has an evidence URL, source type, review date and explanatory note. Official company notices and regulator releases are used; historical enforcement actions do not establish current violations. Priority is a product triage judgment, not a legal finding or proof a person is exposed.

    python privacy_defense.py intelligence --reviewed-only --canonical-only
    python privacy_defense.py intelligence --category location
    python privacy_defense.py intelligence-status

Search also matches registry IDs and published website/privacy domains. Explicit same_as references with matching normalized legal names inherit the canonical classification; ambiguous aliases are left separate. Counts distinguish entries from canonical entities; neither is a verified count of unique corporate owners. Multiple published domain fields are split into distinct observed edges.

Published privacy channels include scope and review date; listing suppression is not deletion. The source-backed catalog is advisory and does not alter legacy email recipients or submit forms. Some pages require identity verification; no automatic identity upload is provided. A review due marker appears after 180 days. This is a freshness reminder, not automated link validation or legal advice.

The relationship catalog includes only source-supported affiliations; it does not assert that one affiliate transfers data to another. Locally supplied legacy review files still override classifications, with the origin explicitly shown as local. Bundled catalog validation checks schema, URLs, dates and graph endpoints; it cannot verify external claims. Review all links manually before use.


## Privacy-preserving exposure discovery

Run an investigation plan without transmitting any identity:

    python privacy_defense.py discover plan
    python privacy_defense.py discover plan --limit 50

The plan lists people-search leads using directory classification and priority, not evidence that a broker holds your data. It omits platforms, skipped aliases, and brokers with an existing exposure case other than a dismissed candidate. It groups explicit registry aliases and never generates or submits a personal search query. Search for your own data manually on services you trust; search providers and websites may log any query you choose to send. Do not send IDs, addresses or other unnecessary identifiers.

For analysis, create a private UTF-8 JSON file outside the repository with up to 50 results you obtained lawfully about yourself. Each result has exactly three fields: url, text, source. For example, a synthetic fixture:

    [
      {
        "url": "https://example.org/listing",
        "text": "Example Person, Sample City",
        "source": "public_listing"
      }
    ]

Allowed sources: public_listing, search_result, authorized_notification. Maximum 256 KiB per file and 4,000 characters per snippet. Copy only the relevant text; do not include third-party records, full exports or identity documents. The source file remains yours; the program does not remove or encrypt it. Use a private directory, not the repository or a synced location.

    python privacy_defense.py discover scan --own-data --file private-results.json

Omit --file in a private terminal to paste a single-line JSON array using the hidden prompt. The original local profile (name, email, optional second email, city) is read in memory for comparison. No network calls, AI models, scraping, external APIs or browser automation are used. No raw snippets, full evidence URLs or identity values are output or saved by the scanner. The result includes input item number, known registry host, candidate broker IDs, signal labels and candidate confidence. Exact email is a strong candidate; full name plus city is possible; name alone is weak. None establishes identity or exposure. City alone is insufficient. Known website hosts must match exactly after the directory's host normalization. Unmapped hosts are not displayed; shared hosts require manual disambiguation. A negative scan is not proof of privacy.

To record one candidate after checking the original evidence:

    python privacy_defense.py discover review --own-data --file private-results.json --item 1

Specify --broker with a candidate broker ID if the host is shared. Type RECORD at the interactive prompt to approve. The tool records only a suspected exposure, broker ID, source type, public hostname and timestamp using the existing exposure tracker. No request is drafted or sent. Existing exposure cases and skipped brokers are not overwritten. This does not change or reconcile the legacy mail-request state. Confirm exposure separately using the original record command after verifying the listing. The dashboard displays investigation leads and approved suspected exposures. Discovery uses the existing local profile and exposure store; vault protection depends on configuration and migration.


## Personal Privacy Operations Center

    python privacy_defense.py dashboard

The Operations Center is the first dashboard section. It offers snapshot-wide KPI cards, exposure and request distributions, canonical broker risk rankings, an investigation workspace, and a response deadline queue. Search by broker, alias, ID or published host; combine category, priority, exposure, request state, deadline and queue filters; sort by risk, name or earliest deadline. The workspace paginates 25 groups at a time and the deadline queue shows the first 100 open records. Selecting a deadline opens its broker investigation; the selected broker can be opened in the relationship graph. Refresh reloads the local snapshot.

The dashboard groups explicit aliases, but counts each latest exposure record and each request separately so conflicting evidence is not silently collapsed. Risk counts exclude platform entries and missing registry entries. Verified listing removal progress is verified_removed / all non-dismissed exposure records, not a privacy score, population estimate, or proof of complete deletion. No denominator is shown as a percentage when there are no eligible records. Broker-reported removals, no-record replies and independently checked listing removals remain distinct.

Deadline indicators use the original request tracker's initial due_at only when the request is sent, acknowledged or answered and has a valid sent_at. Overdue means the stored deadline is past; due soon is within seven days. Drafts are not sent; blocked and refused requests require review. Follow-up and final-notice timers are intentionally excluded because the legacy tracker may set those when drafting rather than sending. The dashboard does not validate applicable laws or determine regulatory violations.

Investigation details show published channels as inert text, evidence host/type, recorded state, request history and a suggested manual action. It is read-only; recording evidence, changing a case, drafting and sending remain in the original CLI or discovery workflow. No personal profile, raw correspondence or full evidence URLs are added to the dashboard payload. No network requests, local browser storage or external assets are used. Existing plaintext state remains unchanged. Anyone with access to the private loopback dashboard URL may see its snapshot.

Additional tests:

    python -m unittest test_privacy_operations -v
    node --test test_privacy_operations.js


## Continuous Personal Exposure Monitoring System (CPEMS)

CPEMS maintains a local review queue and an audit history of manually recorded exposure events. It is a scheduled reminder and change-detection engine, not a network exposure scanner. It never contacts brokers, sends requests, searches for a person or changes exposure states on its own.

    python privacy_defense.py monitor run
    python privacy_defense.py monitor status
    python privacy_defense.py monitor status --all-active
    python privacy_defense.py monitor ack ALERT_ID
    python privacy_defense.py monitor history --broker ca-1241

Run creates a baseline on the first invocation without labeling every existing broker new. Subsequent runs compare public bundled broker entry IDs and fingerprints, reporting additions, removals and changes in the local snapshot. Registry aliases remain individual registry entries; platforms are excluded. A missing registry entry does not mean a company ceased operations or deleted personal data. Refresh the bundled public dataset using the repository's normal registry update workflow; CPEMS itself never downloads it. Empty/malformed snapshots and decreases greater than half are rejected to protect the previous baseline. Review such changes manually before replacing the monitoring database (which resets alert history).

Review scheduling: broker-reported removal prompts manual verification; verified listing removal prompts another manual review after 30 days for critical priority, 60 for high and 90 for medium or unknown. A skipped broker or skipped alias suppresses its personal review alerts. A user-recorded reappearance creates a critical review alert. CPEMS also reviews initial request deadlines from the original tracker and intelligence/privacy channel freshness. These are internal deadlines, not findings of legal noncompliance. Condition alerts are deduplicated and resolve when their conditions disappear; acknowledging an active condition does not change evidence. A changed due date or resolved-and-recurring condition opens it again. Registry change alerts persist until acknowledged. Acknowledged active alerts can still be viewed with --all-active. The dashboard shows pending alerts and the 50 most recent manual exposure events; it does not run monitoring when opened.

To document another manual check of an already verified-removed listing:

    python privacy_defense.py record BROKER_ID verified_removed --type manual_recheck --confirm

If you manually confirm the same previously removed listing has returned:

    python privacy_defense.py record BROKER_ID reappeared --type manual_recheck --confirm

The tool prompts for the evidence URL and stores only its host. A successful manual recheck creates a new history event and resets the recheck timer. Reappearance is never inferred from registry updates. Use the original discovery and request workflows for further action.

### Schedule locally

Use your operating system's scheduler (not a cloud service) to run the monitoring command daily. For example, a Linux/macOS cron entry (replace both paths with your own absolute paths; use the same FDB_HOME as interactive runs):

    0 9 * * * /usr/bin/python3 /path/to/privacy_defense.py monitor run

On Windows Task Scheduler, run your installed Python executable with the absolute script path and arguments monitor run, using the same user account and FDB_HOME. CPEMS runs once per invocation; there is no installed background daemon or automatic OS notification. Open the dashboard or run monitor status to see alerts. Avoid redirecting case details to shared logs. The daily schedule does not send requests or make external queries.

Monitoring state is stored separately in privacy_monitor.sqlite3 under FDB_HOME (or the default application directory). It stores broker IDs, public record fingerprints, alert metadata and timestamps, not the identity profile or raw evidence. Vault mode encrypts exposure and monitoring metadata after explicit migration; unvaulted mode remains plaintext. Protect it with OS permissions and disk encryption. The dashboard is read-only and shows the last monitoring run rather than silently refreshing it. The original exposure database remains the source of history.

    python -m unittest test_cpems -v


## Optional encrypted identity vault

The core remains standard-library-only unless you enable the vault. Install the optional cryptography package:

    python -m pip install -r requirements-vault.txt
    python privacy_defense.py vault status
    python privacy_defense.py vault enable

Use a private application directory and unique passphrase (at least 12 characters). Before migration, move existing plaintext outbox files into protected storage or delete them after reviewing them. The application refuses migration while the old outbox is nonempty. The vault replaces the legacy state file atomically with an authenticated encrypted envelope, protecting the identity, request text, replies and local state. Newly generated email and HTML drafts are encrypted too. It does not erase previous copies or filesystem history. Vault mode encrypts exposure and monitoring metadata after explicit migration; unvaulted mode remains plaintext. Use full disk encryption. Losing the passphrase means losing access; there is no recovery service.

Run the original CLI and companion normally. Each process unlocks in a private terminal and clears key references when it exits; dashboard stays unlocked until stopped. No passphrase environment variable or command-line argument is accepted. Noninteractive commands that need private state fail closed, including scheduled CPEMS runs; monitor status/history require unlock in vault mode. A secure unattended unlock is not provided. Do not run older versions against the same vaulted directory.

    python privacy_defense.py vault backup my-backup
    python privacy_defense.py vault export send.html

The first command creates a non-overwriting encrypted state backup under vault-backups; it does not include drafts or the separate SQLite files. To recover manually, stop all app processes and place the encrypted backup in the application directory as the state file after separately preserving current data; unlock with the original passphrase. Backups can roll back state and do not prevent rollback attacks. The second command requires typing EXPORT and creates a plaintext copy under plaintext-exports. Open it only when ready to use it, and delete it after use. It may contain identity and letter text. For forms use forms.html; for drafts use the original .eml filename without the .vault suffix. No overwrite is permitted.

Legacy CLI sending now lists the bounded recipient batch and requires typing SEND in an interactive terminal, including auto --send. Scheduled runs must omit --send. The total SMTP batch limit is 0–100 messages, including follow-ups. The MCP default mode exposes bundled public directory data only:

    python fuck_data_brokers.py mcp

For non-vault users who explicitly accept disclosure to a trusted MCP client, start with:

    python fuck_data_brokers.py mcp --allow-private-workflow

This permits the legacy private tool set except sending; private workflows are disabled entirely in vault mode. MCP cannot approve its own access through tool arguments. Review legacy private-mode outputs before using an external client. SMTP credentials are not stored; use a local prompt or existing environment configuration with awareness of its risks. See the threat model for remaining security gaps.

    python -m unittest test_privacy_store -v


## Regulatory evidence and complaint preparation

The complaint workspace identifies requests that may merit review (overdue tracker timer, refusal, identity-document demand, bounce or form issue). It never decides that a law was violated or that a complaint is admissible. Closed requests are not flagged automatically; a specific request can still be previewed manually.

    python privacy_defense.py complaint list
    python privacy_defense.py complaint preview req-abcdef12

Preview includes a chronological timeline of recognized tracker events, dates and up to 1,000 selected-broker exposure events (which may span multiple requests). Day-only legacy logs retain day precision. A written reminder is not a sent reminder; a tracker submission is not proof of receipt. Raw replies were not retained by the legacy reply classifier. Obtain original correspondence and receipts separately.

Potential routing uses the stored request law, not a location lookup. Official routing pages were checked November 28, 2026: CPPA, NAAG state complaint directory, OPC Canada, Quebec CAI, EDPB national authority directory, ICO and Brazil ANPD. No route is assumed for policy-only or unknown jurisdictions. Review the current rules, filing time limits, jurisdiction and required forms yourself. The draft is in English; adapt to the authority's language and required format. Regulators may share submissions with the organisation. Do not send unnecessary personal details.

    python privacy_defense.py complaint export req-abcdef12
    python privacy_defense.py complaint export req-abcdef12 --attach broker_reply=reviewed-reply.txt --attach sent_request=reviewed-receipt.pdf
    python privacy_defense.py complaint export req-abcdef12 --include-request-text

The interactive command previews the selected case and requires typing PACKAGE. Default package contains case.json, complaint-draft.txt, evidence-notes.txt and manifest.json. It does not copy the identity profile, entire tracker, queued mail, full evidence URLs or raw reply contents. The optional tracker request text is explicitly labeled as a current copy, not proof of sending. Only user-selected attachment files are copied, with generic names and a declared evidence type: sent_request, broker_reply, followup_sent, listing, form or other. Supported extensions: PDF, PNG, JPG/JPEG, TXT, EML; eight files maximum, 4 MiB each, 20 MiB combined. Extensions do not establish authenticity or safety. Inspect and redact originals first; do not attach identity documents, credentials or other people's records. The source files remain unchanged; their paths may appear in your shell history.

Vault users receive an encrypted ZIP envelope in the existing outbox and must explicitly export its original ZIP name with the vault export command before reading or sharing. Non-vault users receive a private plaintext ZIP in complaint-exports. Neither format is automatically uploaded or filed. Vault mode encrypts exposure and monitoring metadata after explicit migration; unvaulted mode remains plaintext. Protect and remove exported files after use; review all package contents, complete the draft, and manually submit only what is required via the relevant official channel.

    python privacy_defense.py complaint verify /path/to/complaint-package.zip

The verifier reads a plaintext package without extracting files, rejects unexpected/duplicate members, checks attachment declarations and compares member sizes and SHA-256 hashes with the manifest. It also returns a whole-package SHA-256 digest. Keep that digest separately if you want a later comparison. An unsigned manifest is not a digital signature, trusted timestamp, independent chain of custody, or proof that the underlying claims are true. A malicious party could replace the manifest and all files. The tool does not validate attachments or sign/file complaints.

    python -m unittest test_regulatory_evidence -v


## Native desktop preview

Start from source on a private computer:

    python -m pip install -r requirements-vault.txt
    python desktop_app.py

Tkinter is included with most Windows/macOS Python installers; Linux distributions may require the python3-tk system package. Choose Unlock / start session, then complete the profile wizard. Setup imports the bundled public registry offline and does not replace existing contacts. No cloud account or API key is required.

The desktop uses the same state, vault, exposure and monitoring databases as the CLI. Use a private user account and disk encryption; optional vault mode encrypts identity/request state, new drafts and migrated exposure/monitoring stores. Enable the vault from the desktop after moving any old plaintext outbox files to protected storage. Lock closes private desktop windows, stops the loopback dashboard and clears in-process key references. Close existing browser tabs yourself; clipboard/browser history may retain information. No unattended unlock is provided.

Desktop actions: setup/edit identity, enable/unlock vault, encrypted state backup, open the existing Operations Center, search the local broker directory, prepare one selected draft, review a request, mark a personally submitted request, run CPEMS, see local alerts, scan a user-selected own-data JSON file, record a reviewed suspected exposure, record a manually confirmed exposure or recheck, prepare a complaint ZIP with reviewed attachments, and explicitly export a vaulted file to plaintext. The desktop does not send emails, submit forms, file complaints, fetch live registry data or automate personal searches. Use the existing CLI for advanced workflows and manual correspondence; copy only reviewed information to your trusted mail app.

The monitoring switch schedules checks in the running application at an interval of 5–1440 minutes. It is off by default, is not persisted, and stops when locked or closed. Local dialogs report newly displayed pending alerts, not OS-level background notifications. For unattended unvaulted monitoring use the documented OS scheduler. Registry change detection compares the installed bundled snapshot; updating the application/dataset is required for new registry data.

### Packaging and installation

The desktop build workflow produces native portable packages on Windows, Linux and macOS, plus a per-user Windows Inno Setup installer. It uploads build artifacts to the workflow run. The separate version-tag release workflow validates and gathers these into a draft release for maintainer approval. The packages are unsigned preview builds; verify the source/run before installing. Windows SmartScreen and macOS Gatekeeper may warn or block unsigned builds; do not disable system protections. Use source execution if your system does not trust the binary. Linux and macOS archives preserve executable permissions and symlinks.

To build on your own platform:

    python -m pip install -r requirements-desktop.txt
    python desktop_build.py

Build output is in release/. Unpack the portable archive into a private application folder and run Blackout (Windows: Blackout.exe; macOS: Blackout.app). On Windows the setup executable installs for the current user and offers a shortcut. Uninstall does not remove personal data. Linux/macOS use portable archives rather than native package installers. The package bundles Python, Tkinter, crypto support and all local dashboard/registry resources; no cross-compilation is implied. A source checkout can use desktop_app.py --data-dir with a separate private directory; the packaged executable accepts the same option. Do not put personal state inside the application bundle or a public repository.

The desktop workflow runs headless core tests, a Linux virtual-display GUI smoke test, and a native packaged resource/crypto smoke test. Trigger it manually or with a desktop-v* tag after reviewing CI. Publishing a release and signing/notarizing binaries are separate maintainer actions.


## Production security and recovery

For existing vault users, close older application instances, protect a backup of the application directory, then run:

    python privacy_defense.py vault status
    python privacy_defense.py vault migrate-metadata

Type MIGRATE to approve. Desktop users receive a migration prompt after unlocking. Each existing metadata store is checked against its known schema, copied into memory, encrypted with AES-256-GCM and verified before atomic replacement at its original path. Interrupted migration can be retried. SQLite sidecars must be resolved with the old application closed before migrating. Do not use older app versions with migrated files. New vault metadata stores are encrypted on first write; existing plaintext stores fail closed until migrated. Standard unvaulted mode still uses SQLite files. Encryption covers logical rows, including IDs, timestamps, registry fingerprints and alert history; SQLite queries run in memory with no deliberate plaintext temporary database files. Limits are 100,000 rows per table and 40 MiB per logical snapshot. Old plaintext copies, filesystem history, swap and exports are not securely erased. Use disk encryption and a private account.

    python privacy_defense.py vault full-backup my-recovery
    python privacy_defense.py vault restore /path/to/my-recovery.recovery.vault /path/to/new-private-directory

Full recovery snapshots include encrypted identity/request state, existing encrypted metadata and encrypted outbox files, not external evidence or plaintext exports. They have a 40 MiB inner payload limit and are authenticated under the original vault key. Keep a separate protected copy and the original passphrase. Restore verifies all members before writing, refuses existing destinations and requires explicit approval. The destination parent must exist. Point FDB_HOME or desktop --data-dir to the new directory after verifying recovery; existing absolute draft paths may refer to the old installation. A crash during restore can leave a partial new directory; never reuse it until reviewed. The older state-only backup command remains available. Recovery is not rollback protection.

The security workflow scans Python dependencies with pip-audit, runs Bandit static analysis (full report and high-severity/high-confidence gate), and produces a CycloneDX dependency SBOM. Desktop build artifacts include SHA-256 checksums and an installed Python dependency SBOM; this is not a complete native binary inventory. Checksums are unsigned. Findings require review; no independent security audit or signed release is claimed. OS keychain integration and unattended vault unlocking remain deferred rather than weakening the passphrase boundary.

## Product identity and compatibility

BC's Blackout is the Breaking Circuits product name. Legacy CLI commands, FDB_HOME, the default data directory and vault formats are unchanged. The Windows installer retains its previous AppId and installation directory for upgrade compatibility. The packaged executable is now Blackout. See [quick start](BLACKOUT_QUICKSTART.md) and [release process](RELEASE_PROCESS.md).
