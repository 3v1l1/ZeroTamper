# Reporting a security issue

For private evaluation, contact the maintainer directly through the channel that provided this build. For a public beta, use **Security → Advisories → Report a vulnerability** on the official ZeroTamper GitHub repository. If the button is missing, keep the report private. Never include sensitive findings in public issues.

Include the app version, archive SHA-256, OS, observed behavior and a minimal example using synthetic data. Omit credentials, private keys, personal scan reports and machine identifiers.

The initial test platform is openSUSE Tumbleweed x86_64 without administrator audits. Keep the administrator helper disabled. Debian and Arch are experimental.

Before announcing a public beta, enable and monitor GitHub private vulnerability reporting, verify the reporting button and publish the final archive digest and public key PEM fingerprint through a separate trusted channel.
