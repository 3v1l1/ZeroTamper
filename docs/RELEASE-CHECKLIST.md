# ZeroTamper RC16 release checklist

**Local evaluation only · 29 December 2026**

## Candidate under test

Use `ZeroTamper-v0.9.0-rc16.tar.gz` and its separately supplied SHA-256. The archive is unsigned. Never reuse a previous archive digest. The helper signature covers only its own manifest.

- [ ] Check the exact archive and record its digest, source commit and test environment.
- [ ] Run the regression suite and both installer scripts with approved wheels.
- [ ] On a test desktop, run Quick Scan and confirm Audit offers only Lynis and AIDE imports.
- [ ] Verify cancellation, retained alerts, encrypted report round-trip and restored permissions.
- [ ] Keep public release blocked until the Qt requirements below pass.

## Historical RC15 desktop results only

| Check | Observed result |
|---|---|
| Python and Qt bindings | CPython 3.13.18 and PySide6 6.12.1 |
| Unit and regression suite | 1,369 total, 1,364 passed, five Debian-specific skips, zero failures |
| Packaging | Installer security and installation smoke scripts passed |
| Desktop | Window visible, no portal warning observed during the launch check |
| Quick Scan | 103 files scanned, zero engine hits, one error and one MaxFileSize alert. Incomplete coverage |
| Mixed alerts | Both views displayed the signature sample first and the oversized file separately |
| Deep scheduling | Three temporary targets exercised three phases. A later detection survived. This was a fixture test |
| Release check | Blocked on the pinned Qt dependency |

Compatibility checks used disposable signing keys. RC9, RC14 and RC15 verified the RC9 and RC15 test references and rejected changed copies. These checks do not certify every historical baseline. The isolated test harness called OpenSSL directly. Production trust checks were unchanged.

## Before any public release

- [ ] Confirm repository ownership, intended visibility and the exact reviewed commit. Keep private staging data outside the repository. Exclude keys, reports, databases, local logs and virtual environments. Verify the intended contents of the release archive independently of Git ignore rules.
- [ ] Resolve [Qt CVE-2026-124650](https://www.qt.io/blog/security-advisory-cve-2026-124650-qt). Review matching Linux wheels and update both dependency pins and hashes. The current release check accepts matching 6.12.x versions from 6.12.2. A different series or a vendor backport needs separate review.
- [ ] Install the new lock in a clean environment. Run the release check on the exact source tree. RC16 currently refuses release. Never interpret the local suite’s exit code as release approval.
- [ ] Review all beta wording in README, SECURITY, release notes, installer and guide. Keep version strings consistent. State the tested distribution, incomplete coverage behavior and experimental platforms. Keep the helper disabled and check for previously installed copies.
- [ ] Establish a monitored private security contact. Once the source repository is public, enable GitHub private vulnerability reporting. Verify the intended reporting flow from a tester account before inviting reports. Keep sensitive findings out of public issues.
- [ ] Repeat the suite and both installer scripts with a hash-verified wheelhouse. Confirm each script actually ran. Test launch, Quick Scan, cancellation and recovery, mixed detections, encrypted export and decryption, and signed reference comparison. Record the limits of any live Deep Scan.
- [ ] Build the final archive once. Sign its checksum manifest with the release key, verify from a clean directory and publish the archive digest and public-key fingerprint through an independent trusted channel. Never distribute a private key or passphrase.

## Local verification commands

Use the extracted RC16 source directory as a regular desktop user. The standard verification script uses a compatible existing Python environment. Set ZEROTAMPER_WHEELHOUSE to the approved wheel directory for installer tests.

```bash
bash verify-rc16.sh --quick
```

Run the release gate separately. A blocked result stops publication. The release invocation alone does not run the live Quick Scan.

```bash
bash verify-rc16.sh --release
```

## Verify the eventual signed release

Obtain the archive, public key, checksum manifest and detached signature. Before running verification commands, compare the public-key PEM digest and the exact archive digest with independently trusted values. Check that the manifest names the intended archive. Stop on any mismatch.

```bash
sha256sum zerotamper-release.pub
openssl pkeyutl -verify -rawin -pubin -inkey zerotamper-release.pub \
  -in SHA256SUMS -sigfile SHA256SUMS.sig &&
sha256sum --strict -c SHA256SUMS
```

## Release decision

Record the final version, commit, archive digest, verification date, test environment, observed skips, known gaps, reporting owner and go/no-go decision. RC16 remains unsigned and blocked for publication.
