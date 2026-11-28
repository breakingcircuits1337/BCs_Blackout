# Legacy CLI reference

BC's Blackout retains the original CLI for existing users and advanced correspondence workflows. Start by downloading the whole repository, not a single script.

    python fuck_data_brokers.py --help
    python fuck_data_brokers.py

Use the menu to set up your own profile, refresh the public broker list, search the directory and prepare a targeted draft. Start with brokers for which you have relevant evidence. A request may disclose your identity to a broker that did not already know it.

    python fuck_data_brokers.py find "people"
    python fuck_data_brokers.py letters --match "people"
    python fuck_data_brokers.py skip "advertising"

Review recipients and request contents before acting. In standard mode the send page and form page are stored under outbox. Vault users explicitly export the corresponding encrypted file before opening it:

    python privacy_defense.py vault export send.html
    python privacy_defense.py vault export forms.html

Only open a page after it has been generated. Explicit exports are plaintext. Review destination links, complete forms and CAPTCHA manually, and use a trusted email application to submit reviewed drafts. If you prefer the original SMTP command, run python fuck_data_brokers.py send in an interactive private terminal and approve the displayed batch. Use an app password where required by your provider. Do not pass the password in a command-line argument.

After actual submission, record the exact request reference:

    python fuck_data_brokers.py sent req-1a2b3c4d

Paste a broker's response using the reply command or use the documented mailbox workflow. Classifications are local tracker interpretations, not independently authenticated evidence. A drafted reminder is not a sent reminder. Review any refusal, identity-document demand, or final notice before acting.

The original auto command refreshes public registries and prepares local drafts and reminders. Do not schedule unattended sending. Vault mode requires interactive unlocking for private operations.

Default MCP provides public broker directory access:

    python fuck_data_brokers.py mcp

Trusted unvaulted users may explicitly opt into legacy private MCP workflows with the startup flag documented in the technical guide. This can expose sensitive information to the MCP client. MCP cannot send mail or unlock a vault. No cloud account or external AI service is required.

For California residents, the state's own DROP service is another option; check current official instructions at https://privacy.ca.gov/drop/. Privacy rights and deadlines vary by jurisdiction and facts. The application provides preparation and tracking, not legal advice.

See [the technical guide](privacy-defense.md) and [privacy notice](../PRIVACY.md).
