# ZeroTamper — v0.9.0-rc15

**Linux device integrity monitoring, malware scanning and encrypted reporting.**

ZeroTamper is an offline-first Python and Qt desktop app. It checks startup entries, compares selected files against a signed baseline and runs on-demand ClamAV scans. The dashboard separates detections from checks that could not finish.

> [!WARNING]
> **Development build · RC15 is for local evaluation only.** The [Qt dependency](#security-and-dependencies) blocks a public beta. Use a test system, run as an ordinary user and leave the administrator helper disabled.

![Custom scan dashboard showing one ClamAV detection and 16 checks without a verdict](docs/images/scan-dashboard.webp)

*RC6 test session on openSUSE Tumbleweed. A detection in one check can appear alongside incomplete coverage in others. The screenshots show earlier builds and may differ from RC15.*

## Start here

You can run a first scan without a baseline. If you are reviewing the source, see the [test instructions](#tests) and [known limitations](RELEASE_NOTES.md).

1. [Check requirements and install packages](docs/USER-GUIDE.md#what-to-install-first) with zypper, dnf, apt or pacman.
2. [Check available tools](docs/CHECK-TOOLS.md) and update ClamAV signatures before malware scans.
3. [Verify the RC15 archive and run your first scan](docs/USER-GUIDE.md#your-first-scan). [Read the dashboard](docs/USER-GUIDE.md#read-the-dashboard) before acting on a result.

[PDF guide](docs/ZeroTamper-RC15-User-Guide-v3.pdf) · [Tester feedback](docs/TESTER-FEEDBACK.md) · [Security reporting](SECURITY.md) · [Release checklist](docs/RELEASE-CHECKLIST.md)

The tested desktop is openSUSE Tumbleweed x86_64. Debian, Ubuntu and Arch Linux are experimental. Fedora setup instructions are included, but its package integrity profile is pending.

## What a scan can tell you

Startup checks retain the 256 KiB lookup budget. When long paths would fill it, the live scan uses fixed-width identifiers to locate gaps without discarding unrelated comparisons. An inaccessible subtree remains uncertain.

A previously verified file or directory that becomes unverifiable requires review. A coverage gap suppresses a removal verdict only in the affected subtree, or globally when the gap cannot be attributed. Partial results cannot establish that the machine is clean.

The desktop application lives in a user-writable directory. Software running as your account could modify it.

## Export an encrypted report

![RC7 report encryption dialog with Public key, Cancel and Passphrase choices](docs/images/encrypted-export.webp)

Choose **Export report → Encrypt report (.age)**, then **Passphrase** or **Public key**. Confirm a new passphrase or paste a verified age recipient public key. Choose a new destination. The report is encrypted from memory. Keep the passphrase or the corresponding private identity safe. Cancelling ends this export. Your Vault defaults stay unchanged.

The recipient field can suggest the public key currently in Vault. Verify it before confirming. Edits apply only to this export. Existing reports are preserved. Repeat exports suggest a numbered filename. Run a scan first if Vault has no current report.

## Scan coverage in RC15

Deep Scan starts up to three ClamAV processes in sequence. It checks system configuration and binary directories first, temporary storage next, then the remaining targets. Each phase shares the remaining time equally with later phases. Unused time rolls forward. If one phase times out, the next can still run. A large directory can still delay other directories within its phase. The overall time and output limits remain in effect. Retry individual paths in Custom Scan.

**Review • not fully scanned** means an engine limit prevented complete inspection. Look under ClamAV details for up to five reported oversized names and, for directly selected files, the size observed before scanning when available. Names come from scanner output. Inspect original evidence privately before taking action. A file size limit alone does not establish an infection. Other errors can coexist with that limit. ClamAV 1.5.5 can report a size alert and an error for the same file, even when it scans zero bytes. A scan of multiple files may have unrelated errors.

For an installer image, verify the publisher's signed checksum for the exact snapshot before comparing the digest under **Vault → Calculate / Verify SHA-256**. File identity and malware coverage are separate results. A checksum match cannot clear a scan limitation.

New signed baselines use the RC9-compatible startup inventory shape. Scan-only gap lookup tables stay in the report. Entries, recorded observation failures and incomplete-coverage warnings remain in the reference. Previously signed files stay unchanged. RC15 accepts earlier supported signed references. A legacy snapshot without v2 startup evidence cannot establish a new startup comparison. Keep original references and public keys separate and verify their source.

## Deep Scan timing and coverage

Settings lets you select 30, 60, 120 or 240 minutes for the ClamAV stage of the next desktop Deep Scan. The default is 120 minutes. Quick Scan keeps its five-minute engine budget and Custom Scan keeps 30 minutes. The desktop shows elapsed time, not a percentage of files. Package and system checks take additional time.

A completed ClamAV summary can include file errors. Review incomplete coverage even when the engine finished. Oversized files inside archives may be skipped silently. A time limit stops the engine. A file size limit restricts the inspection of an individual file. Allowing more time does not raise engine limits. A limit can appear in ClamAV's hit count. Review signature and heuristic alerts separately. Missing totals are unknown. The report includes a clamav_run object for attempted engine captures. Keep reports private because original evidence can contain file paths.

## Security and dependencies

See [SECURITY.md](SECURITY.md) for private reporting. The pinned Qt 6.12.1 is affected by [CVE-2026-124650](https://www.qt.io/blog/security-advisory-cve-2026-124650-qt), a font-loading crash risk. Avoid untrusted fonts. Public builds require matching patched Qt 6.12.x, PySide6 and shiboken6 versions starting at 6.12.2, with reviewed wheel hashes. Run `bash verify-rc15.sh --release` before packaging. Local tests can pass while the release check is blocked. This guard does not patch Qt.

## Before running this candidate

**Leave the administrator helper disabled for external testing.** Skip the helper installation and AIDE setup below. If a helper is already installed, do not authorize live audits from this build. The regular desktop installer runs without installing the helper.

For a public release, obtain the named archive, SHA256SUMS, SHA256SUMS.sig and zerotamper-release.pub. Compare the public key PEM SHA-256 and archive SHA-256 with values obtained through an independently trusted channel. Verify the detached release signature with `openssl pkeyutl -verify -rawin -pubin -inkey zerotamper-release.pub -in SHA256SUMS -sigfile SHA256SUMS.sig`, then run `sha256sum --strict -c SHA256SUMS` and confirm the exact archive is listed and passes. Private test builds may lack this separate signature. If you cannot verify the archive, stop. A checksum beside the download can detect a damaged transfer but cannot establish who published it.

After verifying the archive, use the desktop app as a regular user. Record the required administrator checks as pending. An imported Lynis or AIDE report is historical evidence and cannot complete a live check.

## Install

The pinned installer requires a Linux x86_64 desktop with glibc 2.34 or newer and CPython 3.10–3.15 with venv and pip. From this directory run `bash install.sh` as your regular user. The installer downloads PySide6 from the Python package index into a dedicated virtual environment; no sudo is used. Open ZeroTamper from your application menu. To uninstall, close the app and run `bash uninstall.sh`. Installation uses `$XDG_DATA_HOME/zerotamper` (default `~/.local/share/zerotamper`). The uninstaller removes that directory and its own launcher; store keys, baselines, reports and encrypted files elsewhere. To launch from source instead, create `.venv`, install `requirements.txt`, and run `python -m zerotamper`.

## Capabilities

- Native read-only Linux checks, startup and device inventories, signed baseline verification using OpenSSL Ed25519.
- Quick, Deep and Custom ClamAV scanning (requires installed ClamAV and its signature databases).
- Optional VirusTotal browser hash lookup after consent; no automatic file uploads.
- Open **Audit** for Lynis, AIDE, rootkit screening and Protected Integrity. Live runs require administrator authorization. Imported Lynis and AIDE reports provide historical evidence.
- Check for cryptocurrency mining indicators using process, startup and network evidence alongside CPU and GPU activity.
- age key/passphrase file and folder protection, encrypted reports and SHA-256 checking. Post-quantum recipient support depends on the installed age version.

Install optional system tools via your distribution's package manager: `age`, `openssl`, `clamav`, `mokutil`, `lynis`, `aide`; common Linux system utilities and GNU tar are also used. Manage FreshClam automatic signature updates in **Settings** on supported systems. Missing engines or unreadable paths reduce coverage. The application is not an EDR, forensic proof of compromise, or hardware attestation system. Baseline signatures do not establish that the original snapshot was clean, prevent replay, or protect against a compromised scanner. Keep trusted signing keys and public trust anchors separately protected. Never upload sensitive files to public analysis services. Folder restoration restricts archive types and may create temporary plaintext data. Back up encryption keys and passphrases securely.

## Reading the dashboard

A scan that finishes on Home opens the Dashboard. If you switch pages during the scan, open Dashboard to see the result. Check completion measures how many checks returned results. It does not measure device safety.

- **Detection** or **Review needed** — read the evidence and any coverage warning together. A scan can find something before it stops.
- **Partial check** — some evidence was inaccessible. A lack of matches leaves a gap.
- **Needs baseline** — load a trusted reference. Only create one from a system you independently trust.
- **Deep Scan only** — use Deep Scan to include package verification.
- **Audit required** — leave this check pending during RC15 evaluation. A standard scan cannot complete a privileged check.

A new device scan starts a new report. Export earlier results first if you need to keep them. Plain JSON may contain paths, account names and system identifiers. Review it before sharing or use encrypted export.

### Cryptocurrency mining indicators

Inspect the process and startup entries behind a match. Confirm whether you authorized the software. High CPU or GPU activity alone cannot establish mining. A device-wide GPU sample cannot identify the responsible program. Games and rendering can produce similar readings.

The process and startup checks recognize known miner names and look for Stratum URLs, including `stratum2+tcp://`, together with mining or account options. A matching TCP port provides context only. A renamed tool using a bare `host:port` or a separate configuration file can be missed. ZeroTamper does not open arbitrary configuration paths from process arguments.

The startup check examines direct service links and one level of `.wants` and `.requires` directories. A link and its regular service target must be root-owned, with trusted directory paths in the same system or user scope under `/etc/systemd`, `/usr/lib/systemd`, `/usr/local/lib/systemd` or `/lib/systemd`. Group or public write access on a target or directory prevents inspection. Link chains, symlinked parent directories, home-directory service links and links to masked units count as gaps. The linked-service count records inspected entries, which can point to the same file. A startup match does not establish that the service ran.

Process visibility varies with permissions. Short-lived programs, browser activity and connections outside the visible network namespace can be missed. The network check considers visible established TCP connections. Unsupported GPU sampling and denied access leave gaps.

## Tests

Run the packaged regression suite with the project virtual environment active.

```sh
QT_QPA_PLATFORM=offscreen python -m unittest discover -s tests -q
```

The installer security test needs an approved wheelhouse. Point `ZEROTAMPER_WHEELHOUSE` at a directory containing the two wheels pinned in `requirements.txt`. Run both tests as an ordinary user in a disposable test environment.

```sh
bash tests/test_installer_security.sh && bash tests/smoke_install.sh
```

## Release status

The RC15 evaluation archive is unsigned. A repository snapshot and the tested archive have different contents. Only use the recorded digest for the exact archive named in the [release checklist](docs/RELEASE-CHECKLIST.md). See [release notes](RELEASE_NOTES.md) for earlier test results, known gaps and remaining release checks. Keep private keys, reports and baselines out of source packages.

## Live administrator audits

> **Maintainers only.** Skip this section during ordinary evaluation. Continue to [License](#license).

The GUI remains unprivileged. Manual Lynis/AIDE imports still work. Live audits require a working desktop polkit agent, `pkexec`, system-installed tools, and the separate fixed-command helper. **The instructions below are for maintainers and authorized validation only.** Do not run the GUI with sudo. Live audits do not request passwordless access, repair files or update the AIDE reference. Third-party engines and their administrator-controlled configuration must be trusted; network isolation is not enforced. The helper uses a private temporary directory, a single-run lock, a ten-minute engine timeout and a cancellation pipe. The unprivileged client enforces a combined authorization and execution deadline of 12 minutes for external audit engines and 3 minutes for protected integrity collection. Cancellation closes the helper input pipe and uses bounded process cleanup. If termination cannot be confirmed, the application reports a warning and rejects incomplete evidence. Dismiss any remaining desktop authentication prompt manually.

Privileged executable paths are checked for trusted ownership, permissions and symbolic-link targets. The administrator audit lock must be a private root-owned regular file with mode 0600. Concurrent administrator audits are rejected. The privileged helper uses bounded process-group termination, but termination of every descendant is not guaranteed.

The dedicated helper location is /usr/libexec/zerotamper/. Older installations may retain the previous helper in /usr/local/sbin/. Cross-distribution compatibility requires verification on each supported distribution. These protections do not constitute an independent security audit. The GUI displays an indeterminate progress indicator, not streaming output.

### Verified helper installation and upgrades

This client requires helper **0.9.0-rc2.2**. The fixed engine arguments are unchanged. An older or modified helper is rejected before the authorization prompt. A missing or different response version also prevents importing the result. Manual imports work without this helper.

The single-use audit helper caps each engine output file at 16 MiB or the stricter inherited file-size limit. It accepts at most 8 MiB per report or diagnostic file and stops before launch if the system limit leaves no headroom. These limits apply to writes. AIDE can read reference databases up to 256 MiB and checks for cancellation between 1 MiB reads before and after the audit.

**Release gate.** The detached signature in this tree covers the helper manifest only. Keep the helper disabled until you have independently authenticated both the release and its signing key. The following commands are for a verified release or a controlled maintainer test.

Before enabling live audits, obtain the expected helper version, manifest digest and release public key fingerprint from the maintainer through a separately trusted channel. Compare the full output of `sha256sum /etc/zerotamper-release.pub` with that fingerprint. The fingerprint here means the SHA-256 of the exact PEM file bytes, including line endings. A key supplied solely by the download cannot establish trust. Stop if any value is unavailable or differs. Check the detached signature and both payload hashes as part of installation.

Maintainers should run the helper tests in a clean, reviewed release tree. On a trusted signing machine, use a dedicated offline Ed25519 release key with OpenSSL 3. Keep this key separate from device baseline keys. From the reviewed `admin` directory run

```sh
sha256sum --check --strict HELPER-SHA256SUMS &&
openssl pkeyutl -sign -rawin -inkey /secure/offline/zt-release.pem -in HELPER-SHA256SUMS -out HELPER-SHA256SUMS.sig
```

Publish only the two named payloads, the manifest and its detached signature with the authenticated release instructions. Distribute the release public key fingerprint independently. Never ship backup copies, caches or private keys. Each changed helper needs a new version, client digest, manifest, manifest pin and signature.

**Administrators.** Use a trusted root console and independently authenticated instructions for the intended release. Never execute the checkout, an installer from it, or the GUI as root. Obtain the four release files as ordinary data and transfer them to a private, root-controlled inbox at `/root/zt-inbox`. Use only plain files, no archives or links. Provision the independently verified Ed25519 public key at `/etc/zerotamper-release.pub`, owned by root and not writable by other users. Stop live audits during installation. Verify the system directories and their ancestors are root-controlled. The following block requires Bash, GNU coreutils and OpenSSL 3. It does not start a scan.

```bash
(
    set -euo pipefail
    export PATH=/usr/bin:/bin
    umask 077
    cd /
    test "$(id -u)" = 0
    test -d /usr/libexec
    test ! -L /usr/libexec
    stage=$(mktemp -d /usr/libexec/.zt-stage.XXXXXXXX)
    trap 'rm -rf -- "$stage"' EXIT
    cd "$stage"
    for file in HELPER-SHA256SUMS HELPER-SHA256SUMS.sig zerotamper-audit-helper zerotamper-aide.conf; do
        src=/root/zt-inbox/$file
        test -f "$src"
        test ! -L "$src"
        test "$(stat -c %s "$src")" -le 262144
        install -o root -g root -m 0600 -- "$src" "$file"
    done
    key=/etc/zerotamper-release.pub
    # BEGIN RELEASE CHECK
    printf '%s  HELPER-SHA256SUMS\n' '4c86a5abf23e8de163b7d446fbde33cc22ea0519ac51583ff04dd53654eea683' | sha256sum --check --strict -
    openssl pkeyutl -verify -rawin -pubin -inkey "$key" -in HELPER-SHA256SUMS -sigfile HELPER-SHA256SUMS.sig
    sha256sum --check --strict HELPER-SHA256SUMS
    # END RELEASE CHECK
    dest=/usr/libexec/zerotamper
    test ! -L "$dest"
    if ! test -e "$dest"; then mkdir -m 0755 "$dest"; fi
    test -d "$dest"
    test "$(stat -c '%u:%g:%a' "$dest")" = 0:0:755
    chmod 0755 zerotamper-audit-helper
    mv -fT -- zerotamper-audit-helper "$dest/zerotamper-audit-helper"
    # Keep the verified example separate from the active AIDE configuration.
    mv -fT -- zerotamper-aide.conf "$dest/zerotamper-aide.conf.example"
)
```

Stop on any error. A failed upgrade may leave the previous helper in place. Reopen the matching client and check helper availability. Do not bypass a failed check. Installation does not initialize or replace an AIDE database.

No external repositories are added automatically. Install tools from trusted distribution repositories; missing engines are reported as not checked. Availability of chkrootkit depends on the configured distribution repositories. Run Quick Scan first, then Audit > Run system audit (Lynis) or Run rootkit screening (chkrootkit). Accept the consent dialog and desktop authorization. The results are attached to the current scan report; another device scan resets the audit findings. Rootkit screening always requires manual review, including zero-indicator results. It is not a comprehensive rootkit detector or evidence that the host is clean.

### AIDE setup (administrator only)

The live AIDE adapter expects AIDE 0.19 and a dedicated root-owned configuration and reference; it will not use a user-selected database or create/update a reference itself. The example monitors eleven path groups where present — `/etc`, `/usr/etc`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/usr/libexec`, `/usr/lib/systemd`, `/usr/lib/security`, `/usr/lib64/security` and `/boot`. Review scope and initialize **only from an independently trusted state**. Do not overwrite an existing reference. If these paths already exist, stop and review them before proceeding.

```sh
sudo install -d -o root -g root -m 0700 /var/lib/zerotamper-aide
sudo test ! -e /etc/zerotamper-aide.conf && sudo test ! -L /etc/zerotamper-aide.conf && sudo install -o root -g root -m 0600 /usr/libexec/zerotamper/zerotamper-aide.conf.example /etc/zerotamper-aide.conf
sudo test ! -e /var/lib/zerotamper-aide/reference.db && sudo test ! -e /var/lib/zerotamper-aide/reference.db.new && sudo aide --config=/etc/zerotamper-aide.conf --init
# Only after successful initialization and review:
sudo mv -n /var/lib/zerotamper-aide/reference.db.new /var/lib/zerotamper-aide/reference.db
sudo chmod 600 /var/lib/zerotamper-aide/reference.db
```

Then use Audit > Run file integrity check (AIDE). Retain independently trusted reference backups. The ordinary user uninstaller does not touch privileged components or the AIDE reference. To disable live audit access, an administrator can remove the helper with `sudo rm /usr/libexec/zerotamper/zerotamper-audit-helper`; retain the reference unless you deliberately decide to remove it. Do not run audits while upgrading/removing the helper.

ZeroTamper makes newly exported JSON reports owner-only (0600), refuses to overwrite existing report paths, clarifies encrypted-report save dialogs, and labels checksum verification more clearly. VirusTotal still explicitly requests a file before lookup. Rootkit results are unsigned heuristic evidence; live audits and privilege/cancellation behavior require validation on real Linux desktops before release.

## License

ZeroTamper is licensed under the MIT License. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Private key protection and migration

ZeroTamper requires passphrase protection for newly generated
private keys.

### Supported private keys

- Ed25519 signing keys: encrypted PKCS#8 using AES-256-CBC
  and PBKDF2-HMAC-SHA256 with 600,000 iterations.
- Classic X25519 age identities: passphrase-protected
  using age native encryption.
- Hybrid ML-KEM-768 + X25519 identities: supported when
  the installed age engine provides this capability.

New private key passphrases require at least 12 characters.
Long, unique passphrases are strongly recommended.

Public key encryption and signature verification do not
require private key passphrases.

### Legacy key migration

Use Protect existing signing key on the Baseline page,
or Protect existing private identity on the Encryption page.

Migration preserves the original public key and creates
a new encrypted private key file with restricted permissions.

Original private keys are never automatically overwritten
or deleted. Verify the protected copy before securely
retiring the original.

Migration cannot undo previous private key exposure.
Rotate compromised keys instead.

### Security limitations

Passphrases are not intentionally saved to persistent storage
by ZeroTamper. Sensitive material is processed in memory,
but guaranteed memory erasure is not provided.

Private key encryption does not protect against an already
compromised operating system or malicious privileged processes.

Lost passphrases cannot be recovered by ZeroTamper.

Public-key encryption provides confidentiality, not proof
of sender identity.

## Administrator-protected configuration integrity

For authorized maintainer validation only, **Audit → Run Protected Integrity** requests administrator authorization. Skip this step during RC15 evaluation.

- The desktop application remains unprivileged.
- Authorization is handled by the system's Polkit mechanism.
- The helper accepts only predefined operations and paths.
- Collects SHA-256 hashes, ownership, group, permissions
  and file sizes without exporting raw configuration contents.
- Covers 13 fixed system files and 14 configuration directories,
  including vendor configuration paths used by openSUSE.
- Enforces file-size, total-read and directory-entry limits.
- Rejects symbolic links, special files and unsafe ownership
  or permissions.
- Supports cancellation and bounded collection deadlines.
- Includes collected evidence in Ed25519-signed baselines.
- Supports older inventory schemas without treating newly
  supported paths as confirmed tampering.
- If a new live attempt fails or is cancelled, the report can retain the previous result as historical evidence. An earlier alert stays visible. An earlier clear result cannot clear the failed attempt. The failed attempt removes stale protected inventory from the snapshot used for signing.

### Limitations

Symbolic links, inaccessible files and unsupported directory
structures can cause partial coverage. Directory enumeration
is non-recursive. Collection is not an atomic filesystem snapshot.
Filesystem operations blocked in the kernel may exceed deadlines.

A valid signature authenticates a reference, not device safety.
Create baselines only after independently establishing trust.
A compromised operating system can falsify collected evidence.

### Usage

1. Run a normal device scan.
2. Open Audit and select Run Protected Integrity.
3. Approve administrator authorization.
4. Review the dashboard and original evidence.
5. Compare against an independently trusted signed baseline.

Without a compatible baseline, collected evidence remains
available, but the comparison verdict is NOT CHECKED.

## Secure archive restoration

Automatic encrypted folder restoration enforces:

- Maximum individual file size: 8 GiB.
- Maximum extracted content: 20 GiB.
- Maximum filesystem entries: 50,000.
- Maximum path depth: 32 components.
- Maximum archive path length: 4096 bytes.
- Maximum individual metadata size: 64 KiB.
- Maximum combined metadata size: 64 MiB.
- Maximum metadata nesting: 8.
- Maximum decompressed stream: 20.25 GiB.
- The cooperative extraction deadline starts at 600 seconds and grows by one second per 4 MiB decompressed, up to two hours. Archive byte, entry and disk-space limits still apply.
- Vault data transfers gain the same time allowance based on input size. Small key operations retain short limits.
- Use Cancel in Vault to request a stop. A pending filesystem operation may need to return first. Wait for cleanup before closing the app. Cancellation before publication discards staged output. A completed output is kept if publication wins the race.
- Disk-space reserve checks: 512 MiB.
- Kernel-enforced temporary decryption output limits
  using prlimit from util-linux.

Restoration rejects unsafe paths, symbolic links,
hard links, sparse files and special files.

Decryption completes before extraction begins.
Files are restored inside a private staging directory
and published without overwriting existing destinations.

Restored files use permissions 0600 and directories 0700.
Original executable permissions are intentionally not restored.

### Limitations

Global PAX metadata is unsupported. Large archives may
exceed automatic restoration limits. Disk-space checks
cannot guarantee capacity against concurrent writes.

Processing deadlines are cooperative. Internal Python
tarfile parser compatibility requires cross-version testing.

Temporary plaintext is removed on handled failures,
but secure erasure and crash cleanup are not guaranteed.

Folder restoration requires age and prlimit.

## Signed baseline trust and freshness

ZeroTamper authenticates signed references using Ed25519
and an independently trusted public key.

Additional trust checks include:

- Freshness warnings for baselines older than 90 days.
- Future timestamp warnings beyond five minutes.
- Invalid or timezone-less timestamp warnings.
- Possible rollback warnings when replacing an active
  reference with an older reference.
- Conflict warnings for different snapshots sharing
  the same creation timestamp.
- Explicit confirmation with No as the default choice.
- Preservation of the active authenticated reference
  and existing results when a new import fails.
- Informational classification of valid signatures.
- Freshness reassessment during device scans.

Invalid cryptographic signatures cannot be overridden.

### Limitations

Timestamp warnings depend on the local system clock.
Rollback assessment compares against the active reference
within the current session. It is not persistent or
hardware-backed rollback protection.

A valid signature does not establish device cleanliness,
reference freshness or hardware authenticity.

Keep independently verified references and public key
fingerprints on trusted external storage.

## Malware scan coverage and signature freshness

ZeroTamper uses standalone ClamAV scanning without requiring
a persistent antivirus daemon.

- Quick Scan checks user startup and executable locations. It checks the configured XDG Downloads folder within the home directory and the default ~/Downloads if present. From each top level it selects up to 100 recent regular files, using the newer of modification and inode-change times within seven days. Missing, unsupported or unverifiable download locations limit coverage. Use Custom Scan for a download folder outside your home or for broader coverage.
- Deep Scan includes the user's home, system executables, libraries,
  configuration (including /usr/etc and /usr/libexec where present), boot files, temporary directories, spool files,
  shared resources and selected service directories.
- Standard merged /usr aliases are deduplicated.
- Custom Scan accepts a selected file or directory.
- Arbitrary symbolic links and unrestricted root scans are rejected.
- Nested mounts are excluded where identified. Exclusions and missing mount information mark coverage incomplete. Run a separate Custom Scan for a mounted location.
- Files are never automatically deleted or quarantined.

Signature freshness is assessed using the database date reported
by ClamAV before scanning:

- Fresh: up to 24 hours.
- Aging: over 24 hours, up to 48 hours.
- Stale: over 48 hours.
- Unverified: missing, invalid or excessively future-dated timestamp.

Aging, stale or unverified signatures downgrade an otherwise
negative verdict to REVIEW. Signature detections retain priority.

Reported scanner errors, skipped targets, exceeded engine limits
and truncated output generate incomplete coverage warnings.

Scanning runs with ordinary user permissions. Deep Scan is not
a complete system scan, and a negative result cannot prove that
a device is malware-free.

In **Settings → ClamAV automatic updates**, confirm the system-wide change to enable FreshClam. This can download signatures in the background. Refresh status to see scheduling and local signature freshness separately. A running timer does not confirm a successful download. The reported database date can still be old immediately after an update.

If ClamAV reports an alert and incomplete coverage, inspect the alert first. The JSON finding carries `coverage_incomplete` alongside its status. Check the reason in the evidence and rescan affected files after addressing the limitation.

## Rootkit screening interpretation

Run chkrootkit from **Audit** through the administrator-authorized helper. Investigate reported indicators, including possible installations, packet sniffers and hidden process counts. A legitimate network service may trigger a packet sniffer warning.

ZeroTamper distinguishes:

- Potential textual indicator lines.
- Reported suspicious path-list lines.
- Skipped or unsupported check lines.
- Engine exit codes and diagnostic messages.
- Incomplete or truncated evidence.

Routine progress headings are not counted as infection indicators.
Reported paths are not confirmed malicious files.

Nonzero normal engine exit codes may retain partial evidence.
Cancelled, timed-out, empty or signal-terminated reports are rejected.

Older reports may lack structured coverage metadata.
Missing metrics are displayed as unknown.

A compromised operating system can conceal evidence.
Zero indicators do not establish absence of rootkits.
No automatic remediation or file deletion is performed.

## AIDE reference integrity and signed baseline protection

ZeroTamper measures SHA-256 fingerprints of the administrator-owned
AIDE configuration and reference database before and after live checks.
Observable reference changes during execution cause evidence rejection.

Reference files must be private, regular, root-owned files.
Symbolic-link aliases and hard-linked reference files are rejected.

The supplied AIDE 0.19 configuration covers eleven selected system
path groups, where present. It monitors regular-file content hashes,
permissions, ownership, file size, file type and symbolic-link targets.
Timestamp-only changes are intentionally excluded.
ACLs, extended attributes and full filesystem coverage are not provided.
The example omits most shared libraries and kernel modules, including
the module trees under /lib/modules and /usr/lib/modules. A clean
comparison says nothing about files outside the configured paths.

Completed live checks without reported changes or diagnostics may
contribute reference fingerprints to an Ed25519 signed baseline
after explicit user approval.

Unsigned imported reports cannot establish reference trust.
Reference mismatches and device identity mismatches require review.
Removing or replacing signed AIDE reference metadata triggers a warning
when an existing authenticated baseline is active.

Reference matching authenticates consistency with the selected signed
snapshot, not original system cleanliness. Protection is session-based
and does not prevent persistent rollback or a compromised OS from
concealing evidence.

Reference initialization and replacement remain administrator-controlled.
Preserve independently trusted reference backups.
Never rebuild a reference merely to remove integrity warnings.

Validated on openSUSE Tumbleweed with AIDE 0.19.2:
8,072 filesystem entries, live reference comparison, signature tampering
rejection and end-to-end GUI enrollment.

## Startup persistence inventory v2

ZeroTamper inventories 23 selected startup directories and
26 individual startup file paths by default.

The scanner supports bounded recursive traversal, systemd
drop-ins, cron locations, desktop autostart, shell startup
files and selected SSH startup-related configuration.

Regular files are hashed using SHA-256. Ownership, permissions,
directory metadata and symbolic link targets are recorded.
The startup inventory records link text and attempts to hash eligible regular targets through a pinned file descriptor. Linked directories are never traversed. A systemd link to /dev/null records a mask.

Resource limits:
- Maximum traversal depth: 8
- Maximum visited entries: 4096
- Maximum individual hashed file size is 1 MiB. Larger regular files retain metadata and a coverage warning.
- Combined read budget: 64 MiB
- Cooperative scan deadline: 30 seconds

Directory-relative file descriptors and identity revalidation
reduce observable filesystem replacement risks. They do not
provide an atomic snapshot or prevent every filesystem race.

Persistence v2 evidence is protected by Ed25519 signed baselines.
Comparison requires an authenticated reference, matching device
identity and compatible monitoring scope.

Legacy persistence v1 references remain supported.
Replacing or removing active signed v2 evidence requires
explicit approval when a warning is presented.

Incomplete coverage is reported explicitly. Unknown comparison
counts are never presented as zero.

Validated on openSUSE Tumbleweed with 49 configured locations
and 161 observed entries during development.

Known limitations:
- Administrator-only cron locations may be inaccessible.
- Startup link targets that cannot be inspected leave a coverage gap.
- Not comprehensive persistence or malware detection.
- No hardware-backed identity or persistent rollback protection.
- No automatic remediation.
- Cooperative limits cannot interrupt every blocking filesystem call.

Never weaken system permissions to obtain a clean result.
Matching a signed inventory does not establish device safety.

## Dependency security and reproducible installation

The development dependency lock uses PySide6-Essentials
and Shiboken6 at exact versions with SHA-256 wheel hashes.

Supported lock platform:
- Linux x86_64
- glibc 2.34 or newer
- CPython 3.10 through 3.15, subject to compatibility testing

The installer requires binary wheels, enforces approved
hashes and uses an explicit package index.

For offline installation using previously approved wheels:

    ZEROTAMPER_WHEELHOUSE=/absolute/path/to/wheels bash install.sh

The installer rejects artifacts with unexpected hashes.

See [release notes](RELEASE_NOTES.md) for installer verification results.

Dependency security review on 2026-12-23:
PyPI and OSV returned no advisories for the two pinned
Python package versions.

This does not establish native Qt library safety.

Known native advisory: CVE-2026-124650 affects Qt GUI
font loading in Qt 6.12.1. No explicit external font-loading
API was identified in the ZeroTamper source inspection.

Review patched Qt dependencies before public release:
https://www.qt.io/blog/security-advisory-cve-2026-124650-qt

Dependency updates require reviewed wheel hashes,
vulnerability checks and full regression testing.

Hash verification establishes artifact consistency,
not independent publisher trust or runtime security.


## Installed package integrity

Deep Scan includes read-only verification of selected
installed packages against local package metadata.

Deep Scan targets PAM, OpenSSL 3 libraries, util-linux and Python in
addition to the original core packages. RPM and dpkg look up the
owners of python3 and the running Python version's system command.
Debian checks the libssl3 and libssl3t64 alternatives. Arch checks the
python and openssl packages directly. Custom interpreters, virtual
environments and third-party Python packages can fall outside this scope.

Verification is limited to 32 packages. The default 60-second budget
is checked between packages. Discovery and an operation already running
can extend elapsed time. Review coverage limitations and unavailable
tools before drawing conclusions.

### Verification backends

- RPM: live tested on openSUSE Tumbleweed.
- dpkg: implemented and unit tested; live Debian-family
  compatibility testing remains pending.
- pacman: implemented and unit tested; live Arch-family
  compatibility testing remains pending.
- Fedora, RHEL, Rocky Linux, AlmaLinux and other RPM
  profiles require distribution-specific validation.

### Security controls

- Trusted executable discovery.
- Restricted subprocess environments.
- Private temporary configuration directories.
- Bounded captured output and execution timeouts.
- Cancellation and process-group cleanup.
- Conservative system metadata path validation.
- Automatic distribution and package selection.
- Structured evidence with explicit coverage limitations.

### Result interpretation

- NO FINDING: no differences reported in the evaluated scope.
- REVIEW: reported differences or missing files need inspection.
- NOT CHECKED: verification is unavailable or incomplete.

Package changes may result from legitimate updates or
administrator configuration.

### Limitations

- Only selected installed packages are evaluated.
- Local package metadata and the running OS must be trusted.
- Digest-eligible records are not confirmed successful hashes.
- Debian verification relies primarily on recorded MD5 digests.
- Arch digest coverage remains unknown.
- Concurrent package updates can affect results.
- The overall scan budget is cooperative, not a hard deadline.
- Process-group cleanup is not a complete sandbox.
- Evidence retention and presentation are bounded.
- Package verification does not establish malware presence,
  independent package authenticity or complete device safety.
- No automatic package repairs or permission changes are performed.

Quick and Custom scans do not execute package verification.
Package evidence remains separate from signed device baselines.
