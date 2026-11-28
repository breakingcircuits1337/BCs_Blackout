# Contributing to BC's Blackout

Thank you for helping improve personal privacy defense. Keep the project local-first, evidence-based and human-controlled.

- Open an issue or pull request with a focused change, clear rationale, tests and any privacy/security consequences.
- Use synthetic fixtures and reserved example domains only. Do not commit real names, correspondence, access tokens, private URLs, personal data directories, encrypted vaults or screenshots of real cases.
- Keep legacy state and CLI compatibility or document an explicit migration. Do not introduce automated personal searches, unattended sending, automatic complaint submission or unsupported claims of exposure.
- Run python -m compileall -q ., python -m unittest -v, and node --test test_privacy_graph.js test_privacy_operations.js. For desktop changes run the core tests, GUI smoke on a supported display and native packaging workflow. Security and release changes should pass the security workflow.
- Follow the existing MIT license and preserve upstream copyright. For vulnerability reports, see SECURITY.md rather than publicizing sensitive details.

Maintainers review PRs before merging. Version tags and draft releases are separate from PR approval; public release requires a maintainer's review.
