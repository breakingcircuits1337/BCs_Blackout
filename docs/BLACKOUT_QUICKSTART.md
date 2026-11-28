# BC's Blackout — quick start

![Blackout mechanical griffin](../blackout-mark.svg)

## Install and verify

Use the official repository's Releases page after a maintainer publishes an approved build. Download the package for your system and architecture plus SHA256SUMS. Compare the relevant digest with a local SHA-256 utility before extraction or installation. Checksums are not publisher signatures. Unsigned preview binaries may be blocked by system protections; use source execution rather than bypassing them.

- Windows: run the per-user setup executable or extract the portable ZIP and launch Blackout.exe.
- Linux: extract the TAR.GZ into a private application folder and launch Blackout.
- macOS: extract the TAR.GZ and open Blackout.app if trusted by your operating system.
- Source: install the optional vault dependency using requirements-vault.txt and run desktop_app.py. Tkinter may require a system package on Linux.

The desktop and CLI share the original FDB_HOME directory (default .fuck_data_brokers in your home). Uninstalling the application does not delete your personal records. Keep the application files separate from private data.

## First session

Select Unlock / start session. Configure your own name, email, city and jurisdiction; choose only information you are comfortable disclosing in a request. The bundled directory is imported offline. Enable the encrypted vault if possible, move old plaintext drafts to protected storage first, and use a unique passphrase. Existing vault metadata requires an explicit migration; protect a backup and close older application instances. Keep the passphrase somewhere secure; no recovery service exists.

Open Operations Center. Use filters to find possible brokers and investigate only your own data. A listing candidate or risk label does not establish exposure. Use the offline evidence scan or manually record personally reviewed evidence. The tool stores the evidence host, not the full URL. Never put identity documents or credentials into evidence.

## Requests and monitoring

Search the local directory and prepare one selected broker draft. Review the recipient, legal framework and body. A request can introduce your identity to a broker that did not have it. Send using your trusted mail application or the existing interactive CLI send command. Complete broker forms yourself; do not bypass CAPTCHA or verification requirements. Record actual submission afterward, not the moment a draft is generated.

Run CPEMS now or enable in-session monitoring with a chosen interval. Alerts indicate review tasks, not proof of violations. Verify the original listing manually and record the outcome. Monitoring stops when the app is locked or closed.

If a request remains unresolved, preview its regulatory case, choose relevant redacted evidence, create the local complaint package and review the draft. Check current regulator instructions and manually submit only necessary information. The manifest verifies integrity relative to a package, not authenticity.

## Backup and lock

Use Full encrypted recovery snapshot in vault mode; keep a protected separate copy. Restore into a new directory with the original passphrase using the documented CLI. Explicit plaintext exports remain sensitive; remove them when no longer needed. Lock the desktop when finished and close private browser tabs. Use full-disk encryption and a private OS account.

See [full technical guide](privacy-defense.md), [privacy notice](../PRIVACY.md) and [security policy](../SECURITY.md).
