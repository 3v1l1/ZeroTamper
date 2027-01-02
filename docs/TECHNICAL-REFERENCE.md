# ZeroTamper technical reference

Live administrator checks are disabled in this build. Privileged features below describe helper-enabled builds only.

## Scan coverage in this build

Directory scans spend up to one quarter of the engine budget checking directory metadata before launching ClamAV. A blocked filesystem call can delay this check. The walk adds up to 256 Btrfs subvolumes, including snapshots, to their parent phases. Snapshots may repeat detections. The walker caps pending directories at 8,192. A cap, inaccessible directory, unknown filesystem boundary or path of 4,096 bytes or longer makes coverage incomplete. ClamAV uses an explicit directory depth limit of 4,096.

Mount tables are snapshots. ZeroTamper compares the covering and nested mounts at the beginning and end of the scan. Changes that occur and revert between observations can go unnoticed. Files can also change during the scan. ClamAV skips symbolic links and cannot inspect password-protected archive contents without credentials.

Startup checks cover selected locations. The startup inventory does not run `crontab -l`. The separate mining startup check can inspect an accessible personal cron spool file. The inventory omits Fish conf.d scripts, user D-Bus services, Bash logout hooks and KDE autostart scripts. Static command matching cannot interpret every shell construct.


Deep Scan starts up to three ClamAV processes in sequence. It checks system configuration and binary directories first, temporary storage next, then the remaining targets. Each phase shares the remaining time equally with later phases. Unused time rolls forward. If one phase times out, the next can still run. A large directory can still delay other directories within its phase. The overall time and output limits remain in effect. Retry individual paths in Custom Scan.

**Review • not fully scanned** means an engine limit prevented complete inspection. Look under ClamAV details for up to five reported oversized names and, for directly selected files, the size observed before scanning when available. The dashboard shows a sample. Original evidence can include more records, but the number captured can exceed the number shown. Repeated records can refer to the same file. Scanner paths are unverified and ambiguous names may be withheld. Verify each file independently before acting. A file size limit alone does not establish an infection. Other errors can coexist with that limit. ClamAV 1.5.5 can report a size alert and an error for the same file, even when it scans zero bytes. A scan of multiple files may have unrelated errors.

For an installer image, verify the publisher's signed checksum for the exact snapshot before comparing the digest under **Vault → Calculate / Verify SHA-256**. File identity and malware coverage are separate results. A checksum match cannot clear a scan limitation.

New signed baselines use the backward-compatible startup inventory shape. Scan-only gap lookup tables stay in the report. Entries, recorded observation failures and incomplete-coverage warnings remain in the reference. Previously signed files stay unchanged. This build accepts earlier supported signed references. A legacy snapshot without v2 startup evidence cannot establish a new startup comparison. Keep original references and public keys separate and verify their source.

## Deep Scan timing and coverage

Settings lets you select 30, 60, 120, 240, 480 or 720 minutes for the ClamAV stage of the next desktop Deep Scan. The default is 120 minutes. Quick Scan keeps its five-minute engine budget and Custom Scan keeps 30 minutes. The desktop shows elapsed time, not a percentage of files. Package and system checks take additional time.

Deep Scan queues home after other top-level targets in the final phase. A timeout in that phase can leave home entirely uninspected. The phase list shows planned targets, so it cannot confirm which paths ClamAV reached. Btrfs subvolumes follow the top-level targets in each phase. The preliminary metadata walk uses a stack and may visit home first.

The optional larger-file setting adds `--max-filesize=256M` and `--max-scansize=512M` to each Deep Scan phase. The latter includes extracted data per input. The report records `clamav_run.extended_files` when requested. Defaults, Quick and Custom use the engine's own size limits. File count, recursion, time and output limits still apply. Increased limits can consume more memory, temporary storage and time. ZeroTamper gives ClamAV a private directory under `/tmp` for extracted data, excludes it from scanning and removes it after the scanner exits, including cancellation and timeouts. Cleanup failures require review. Use Cancel and wait for the scanner to exit. With a trusted system setpriv, ZeroTamper requests a Linux parent-death signal to stop the scanner if the launching thread dies. This is best effort. Without setpriv, during early startup or if the signal is cleared, the scanner can outlive the app and its timeout. A forced application kill or power loss may leave extracted data behind. ZeroTamper does not sweep old directories at startup.

Deep Scan reports error counts for phases where the engine supplied a usable error total. An absent total is unknown. Diagnostic lines are grouped by text and may overlap errors and limit alerts. These counts cannot identify individual files.

A completed ClamAV summary can include file errors. Review incomplete coverage even when the engine finished. Oversized files inside archives may be skipped silently. A time limit stops the engine. A file size limit restricts the inspection of an individual file. Allowing more time does not raise engine limits. A limit can appear in ClamAV's hit count. Review signature and heuristic alerts separately. Missing totals are unknown. The report includes a clamav_run object for attempted engine captures. Keep reports private because original evidence can contain file paths.

## Capabilities

- Native read-only Linux checks, startup and device inventories, signed baseline verification using OpenSSL Ed25519.
- Quick, Deep and Custom ClamAV scanning (requires installed ClamAV and its signature databases).
- Optional VirusTotal browser hash lookup after consent; no automatic file uploads.
- Open **Audit** after a scan to import existing Lynis or AIDE reports. These are historical records. Rootkit screening and administrator protected integrity are disabled.
- Check for cryptocurrency mining indicators using process, startup and network evidence alongside CPU and GPU activity.
- age key/passphrase file and folder protection, encrypted reports and SHA-256 checking. Post-quantum recipient support depends on the installed age version.

Install optional system tools via your distribution's package manager: `age`, `openssl`, `clamav`, `mokutil`, `lynis`, `aide`; common Linux system utilities and GNU tar are also used. Manage FreshClam automatic signature updates in **Settings** on supported systems. Missing engines or unreadable paths reduce coverage. The application is not an EDR, forensic proof of compromise, or hardware attestation system. Baseline signatures do not establish that the original snapshot was clean, prevent replay, or protect against a compromised scanner. Keep trusted signing keys and public trust anchors separately protected. Never upload sensitive files to public analysis services. Folder restoration restricts archive types and may create temporary plaintext data. Back up encryption keys and passphrases securely.

## Reading the dashboard

A scan that finishes on Home opens the Dashboard. If you switch pages during the scan, open Dashboard to see the result. Check completion measures how many checks returned results. It does not measure device safety.

- **Detection** or **Review needed** — read the evidence and any coverage warning together. A scan can find something before it stops.
- **Partial check** — some evidence was inaccessible. A lack of matches leaves a gap.
- **Needs baseline** — load a trusted reference. Only create one from a system you independently trust.
- **Deep Scan only** — use Deep Scan to include package verification.
- **Audit required** — use Audit to import a Lynis or AIDE report. **Disabled** checks cannot run in this build.

A new device scan starts a new report. Export earlier results first if you need to keep them. Plain JSON may contain paths, account names and system identifiers. Review it before sharing or use encrypted export.

### Cryptocurrency mining indicators

Inspect the process and startup entries behind a match. Confirm whether you authorized the software. High CPU or GPU activity alone cannot establish mining. A device-wide GPU sample cannot identify the responsible program. Games and rendering can produce similar readings.

The process and startup checks recognize known miner names and look for Stratum URLs, including `stratum2+tcp://`, together with mining or account options. A matching TCP port provides context only. A renamed tool using a bare `host:port` or a separate configuration file can be missed. ZeroTamper does not open arbitrary configuration paths from process arguments.

The startup check examines direct service links and one level of `.wants` and `.requires` directories. A link and its regular service target must be root-owned, with trusted directory paths in the same system or user scope under `/etc/systemd`, `/usr/lib/systemd`, `/usr/local/lib/systemd` or `/lib/systemd`. Group or public write access on a target or directory prevents inspection. Link chains, symlinked parent directories, home-directory service links and links to masked units count as gaps. The linked-service count records inspected entries, which can point to the same file. A startup match does not establish that the service ran.

Process visibility varies with permissions. Short-lived programs, browser activity and connections outside the visible network namespace can be missed. The network check considers visible established TCP connections. Unsupported GPU sampling and denied access leave gaps.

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

This build disables Protected Integrity. Do not install the administrator helper for this build.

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

### Helper-enabled builds only

These controls are disabled in this build.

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

## Rootkit screening in helper-enabled builds only

This evaluation build disables live chkrootkit screening. **Audit** supports importing historical Lynis and AIDE reports only. The following guidance applies to results from helper-enabled builds. Investigate reported indicators, including possible installations, packet sniffers and hidden process counts. A legitimate network service may trigger a packet sniffer warning.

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

## AIDE reference integrity in helper-enabled builds

This build imports historical AIDE reports only. Live reference checks and enrollment described below require a helper-enabled build.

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

See the [release checklist](RELEASE-CHECKLIST.md) for installer verification steps.

Dependency security review on 2026-12-23:
PyPI and OSV returned no advisories for the two pinned
Python package versions.

This does not establish native Qt library safety.

Qt 6.12.1 is affected by [CVE-2026-124632](https://www.qt.io/security-advisories).
Rendering crafted bitmap fonts can expose memory contents. The fix is included
in the required Qt 6.12.2 version floor.

CVE-2026-124650 affects Qt GUI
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
