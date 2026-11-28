# Blackout release process

1. Merge the release PR after all tests, native packages and security checks pass. Review the full Bandit report, dependency inventory and known limitations. Review the upstream MIT notice, privacy notice, threat model, and release notes.
2. Verify the product version in blackout_brand.py and packaging/windows.iss matches the intended tag. Build/install and manually exercise setup, vault enable and unlock, migration, monitoring, dashboard, draft creation, evidence packaging and recovery on the supported platforms. Use only synthetic test data.
3. A maintainer creates and pushes the exact version tag (v1.0.0 for this release) on an approved main commit. The Blackout draft release workflow checks tag/version and main ancestry, invokes the same cross-platform tests, security and desktop package workflows, and requires all of them to succeed.
4. The release assembly validates each platform's checksums and exact package set, names each dependency SBOM distinctly and creates a combined SHA256SUMS. It then creates a GitHub draft release. It never publishes the release or creates a tag automatically. Failed or duplicate release creation requires review, not overwrite.
5. Review the draft assets, build logs, security findings, checksum manifest and install results. Confirm any outstanding unsigned-binary limitations. Publish manually from GitHub only after approval.

Do not treat CI as a security audit. Do not bypass OS signature protections. Code signing/notarization, reproducible builds and a complete native component inventory remain follow-up work. No public binary release is created by merging this PR alone.
