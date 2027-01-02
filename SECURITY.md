# Reporting a security issue

ZeroTamper is in development. Use this build for local evaluation on a test system. No production release is supported yet.

## Report privately

1. Open [ZeroTamper security advisories](https://github.com/3v1l1/ZeroTamper/security/advisories). If **Report a vulnerability** is available, use that private form.
2. If the button is missing and you received a test build directly, reply privately to the maintainer through the channel that supplied it.
3. If neither route is available, keep the details private. You may request a private contact through a GitHub issue with only the text “Please provide a private security contact.”

Never put vulnerability details in public issues, commits or pull requests. Do not upload personal scan reports, real suspect files, passphrases, private keys or machine identifiers.

## What to include

- ZeroTamper version and commit or archive SHA-256, if known
- Linux distribution, desktop and relevant tool versions
- Affected feature and the permissions needed to reproduce the issue
- Expected and observed behavior, impact and minimal steps using synthetic data

For ordinary feedback, use the [tester template](docs/TESTER-FEEDBACK.md).

## Testing boundaries

Run as an ordinary desktop user. Leave the administrator helper disabled, including copies left from earlier builds. The tested platform is openSUSE Tumbleweed x86_64. Other distributions are experimental.

This build pins Qt 6.12.1, affected by [CVE-2026-124650](https://www.qt.io/blog/security-advisory-cve-2026-124650-qt). The same Qt version is affected by [CVE-2026-124632](https://www.qt.io/security-advisories), which can expose memory contents when rendering crafted bitmap fonts. Avoid untrusted fonts. A patched and verified runtime is required before a public beta. See the [release checklist](docs/RELEASE-CHECKLIST.md).
