# ZeroTamper

**Linux device integrity monitoring, malware scanning and encrypted reporting.**

ZeroTamper is an offline-first Python and Qt desktop app. It checks startup entries, compares selected files against a signed baseline and runs on-demand ClamAV scans. The dashboard separates detections from checks that could not finish.

> [!WARNING]
> **v0.9.0-beta.1 · Unreleased.** The [Qt dependency](#security-and-dependencies) blocks startup and release. Do not install this preview. Keep the administrator helper disabled.

![Custom scan dashboard showing one ClamAV detection and 16 checks without a verdict](docs/images/scan-dashboard.webp)

*Test session on openSUSE Tumbleweed. A detection in one check can appear alongside incomplete coverage in others. The screenshots show earlier builds and may differ from the current interface.*

**Qt licensing** — ZeroTamper uses Qt Core, GUI and Widgets through PySide6 and Shiboken under LGPLv3. See the [library notices and replacement instructions](THIRD_PARTY_NOTICES.md), [LGPLv3](LICENSES/LGPL-3.txt) and [GPLv3](LICENSES/GPL-3.txt).

## Start here

You can run a first scan without a baseline. If you are reviewing the source, see the [test instructions](#tests) and [draft beta notes and known limitations](CHANGELOG.md).

1. [Check requirements and install packages](docs/USER-GUIDE.md#what-to-install-first) with zypper, dnf, apt or pacman.
2. [Check available tools](docs/CHECK-TOOLS.md) and update ClamAV signatures before malware scans.
3. [Verify the evaluation archive and run your first scan](docs/USER-GUIDE.md#your-first-scan). [Read the dashboard](docs/USER-GUIDE.md#read-the-dashboard) before acting on a result.

[User guide (PDF)](docs/ZeroTamper-User-Guide.pdf) · [Tester feedback](docs/TESTER-FEEDBACK.md) · [Security reporting](SECURITY.md) · [Release checklist](docs/RELEASE-CHECKLIST.md)

The tested desktop is openSUSE Tumbleweed x86_64. Debian, Ubuntu and Arch Linux are experimental. Fedora setup instructions are included, but its package integrity profile is pending.

## Install

These instructions are for a future validated archive. The current installer can finish with Qt 6.12.1, but the beta will refuse to launch. Wait for the reviewed dependency update and signed archive. The desktop shows `v0.9.0-beta.1` and reports record `0.9.0b1`.

The pinned installer requires a Linux x86_64 desktop with glibc 2.34 or newer and CPython 3.10–3.15 with venv and pip. From this directory run `bash install.sh` as your regular user. The installer downloads PySide6 from the Python package index into a dedicated virtual environment; no sudo is used. Open ZeroTamper from your application menu. To uninstall, close the app and run `bash uninstall.sh`. Installation uses `$XDG_DATA_HOME/zerotamper` (default `~/.local/share/zerotamper`). The uninstaller removes that directory and its own launcher; store keys, baselines, reports and encrypted files elsewhere. To launch from source instead, create `.venv`, install `requirements.txt`, and run `python -m zerotamper`.

### Recover from an interrupted installation

If installation stopped and the uninstaller cannot identify the installation, wait for the installer and pip to exit. Check the installation path above and the desktop shortcut at `$XDG_DATA_HOME/applications/zerotamper.desktop`. When XDG_DATA_HOME is unset or empty, use `~/.local/share`. Only if you can identify a newly created, partial installation, move its directory to an unused backup location. If a shortcut remains, check that it points to that installation before moving it aside too. Keep the backups until you have checked their contents and verified the new installation. If ownership or contents are uncertain, leave the files alone and use a fresh test account.

## What a scan can tell you

Startup checks retain the 256 KiB lookup budget. When long paths would fill it, the live scan uses fixed-width identifiers to locate gaps without discarding unrelated comparisons. An inaccessible subtree remains uncertain.

A previously verified file or directory that becomes unverifiable requires review. A coverage gap suppresses a removal verdict only in the affected subtree, or globally when the gap cannot be attributed. Partial results cannot establish that the machine is clean.

The desktop application lives in a user-writable directory. Software running as your account could modify it.

## Export an encrypted report

![Report encryption dialog with Public key, Cancel and Passphrase choices](docs/images/encrypted-export.webp)

Choose **Export report → Encrypt report (.age)**, then **Passphrase** or **Public key**. Confirm a new passphrase or paste a verified age recipient public key. Choose a new destination. The report is encrypted from memory. Keep the passphrase or the corresponding private identity safe. Cancelling ends this export. Your Vault defaults stay unchanged.

The recipient field can suggest the public key currently in Vault. Verify it before confirming. Edits apply only to this export. Existing reports are preserved. Repeat exports suggest a numbered filename. Run a scan first if Vault has no current report.

## Security and dependencies

See [SECURITY.md](SECURITY.md) for private reporting. The pinned Qt 6.12.1 is affected by [CVE-2026-124650](https://www.qt.io/blog/security-advisory-cve-2026-124650-qt), a font-loading crash risk. Avoid untrusted fonts. Public builds require matching patched Qt 6.12.x, PySide6 and shiboken6 versions starting at 6.12.2, with reviewed wheel hashes. Run `bash verify.sh --release` before packaging. Local tests can pass while the release check is blocked. This guard does not patch Qt.

## Before running this build

**This build disables live administrator audits.** The application will not launch a helper left by an older build. No helper installation is needed. This does not uninstall an existing helper.

For a public release, obtain the named archive, SHA256SUMS, SHA256SUMS.sig and zerotamper-release.pub. Compare the public key PEM SHA-256 and archive SHA-256 with values obtained through an independently trusted channel. Verify the detached release signature with `openssl pkeyutl -verify -rawin -pubin -inkey zerotamper-release.pub -in SHA256SUMS -sigfile SHA256SUMS.sig`, then run `sha256sum --strict -c SHA256SUMS` and confirm the exact archive is listed and passes. Private test builds may lack this separate signature. If you cannot verify the archive, stop. A checksum beside the download can detect a damaged transfer but cannot establish who published it.

After verifying the archive, use the desktop app as a regular user. Record the required administrator checks as pending. An imported Lynis or AIDE report is historical evidence and cannot complete a live check.

## Reading the results

Scans have limited coverage. Package verification omits most shared libraries and kernel modules. Do not sign a baseline on a device you do not independently trust. Repeat the scan if startup collection failed or ClamAV alert evidence was lost.

See the [technical reference](docs/TECHNICAL-REFERENCE.md) for scan coverage, archive restore, baseline trust and package checks. The [helper reference](docs/HELPER-REFERENCE.md) is for maintainers of helper-enabled builds only.

## Tests

Run the packaged regression suite with the project virtual environment active.

```sh
QT_QPA_PLATFORM=offscreen python -m unittest discover -s tests -q
```

The installer security test needs an approved wheelhouse. Point `ZEROTAMPER_WHEELHOUSE` at a directory containing the two wheels pinned in `requirements.txt`. Run both tests as an ordinary user in a disposable test environment.

```sh
bash tests/test_installer_security.sh && bash tests/smoke_install.sh
```

Run `bash verify.sh` for the local suite. Set `ZEROTAMPER_REQUIRE_AGE=1` to require trusted age tools. Otherwise only tests needing unavailable tools skip. CI checks the missing-tool path separately.

For linting, install `requirements-dev.txt` with `--require-hashes --only-binary=:all:` in a separate Linux x86_64 environment. Run `ruff check --select E9,F63,F7,F82 zerotamper tests admin/zerotamper-audit-helper` without autofix.

## Release status

There is no signed beta archive yet. When it is available, compare its SHA-256 with the digest provided separately for that exact archive. GitHub-generated downloads have different digests. See the [release checklist](docs/RELEASE-CHECKLIST.md) and [release notes](CHANGELOG.md).

## License

ZeroTamper is licensed under the MIT License. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
