# ZeroTamper release checklist

**v0.9.0-beta.1 · Unreleased · Startup blocked with the current Qt pins**

## Build under test

Record the exact candidate archive and its separately supplied SHA-256. Confirm the UI shows `v0.9.0-beta.1` and the report records `0.9.0b1`. Never reuse a previous archive digest. The helper signature covers only its own manifest.

- [ ] Check the exact archive and record its digest, source commit and test environment.
- [ ] Verify the final archive contains LICENSE, LICENSES/GPL-3.txt, LICENSES/LGPL-3.txt and THIRD_PARTY_NOTICES.md. After each wheel update, regenerate the wheel manifest and ELF inventory and review the notices.
- [ ] Run the regression suite and both installer scripts with approved wheels.
- [ ] On a test desktop, run Quick Scan and confirm Audit offers only Lynis and AIDE imports.
- [ ] Verify cancellation, retained alerts, encrypted report round-trip and restored permissions.
- [ ] Keep public release blocked until the Qt requirements below pass.

[Earlier desktop verification results](https://github.com/3v1l1/ZeroTamper/blob/802b0ce09c268f73de702610acd8d50101a4dcd4/docs/RELEASE-CHECKLIST.md) apply only to the build tested. Repeat the checks for every proposed release.

## Before any public release

- [ ] Confirm repository ownership, intended visibility and the exact reviewed commit. Keep private staging data outside the repository. Exclude keys, reports, databases, local logs and virtual environments. Verify the intended contents of the release archive independently of Git ignore rules.
- [ ] Resolve [Qt CVE-2026-124650](https://www.qt.io/blog/security-advisory-cve-2026-124650-qt). Review matching Linux wheels and update both dependency pins and hashes. The current release check accepts matching 6.12.x versions from 6.12.2. A different series or a vendor backport needs separate review.
- [ ] Install the new lock in a clean environment. Run the release check on the exact source tree. This build currently refuses release. Never interpret the local suite’s exit code as release approval.
- [ ] Compare the installed application files against the exact verified source archive. A matching sidebar version alone cannot identify the build.
- [ ] Review all beta wording in README, SECURITY, release notes, installer and guide. Keep version strings consistent. State the tested distribution, incomplete coverage behavior and experimental platforms. Keep the helper disabled and check for previously installed copies.
- [ ] Establish a monitored private security contact. Once the source repository is public, enable GitHub private vulnerability reporting. Verify the intended reporting flow from a tester account before inviting reports. Keep sensitive findings out of public issues.
- [ ] Repeat the suite and both installer scripts with a hash-verified wheelhouse. Confirm each script actually ran. Test launch, Quick Scan, cancellation and recovery, mixed detections, encrypted export and decryption, and signed reference comparison. Record the limits of any live Deep Scan.
- [ ] Build the final archive once. Sign its checksum manifest with the release key, verify from a clean directory and publish the archive digest and public-key fingerprint through an independent trusted channel. Never distribute a private key or passphrase.

## Local verification commands

Use the extracted source directory as a regular desktop user. The standard verification script uses a compatible existing Python environment. Set ZEROTAMPER_WHEELHOUSE to the approved wheel directory for installer tests.

```bash
bash verify.sh --quick
```

Run the release gate separately. A blocked result stops publication. The release invocation alone does not run the live Quick Scan.

```bash
bash verify.sh --release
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

Record the final version, commit, archive digest, verification date, test environment, observed skips, known gaps, reporting owner and go/no-go decision. This build remains unsigned and blocked for publication.
