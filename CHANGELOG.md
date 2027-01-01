# Changelog

## Unreleased

### v0.9.0-beta.1 · draft

The beta targets openSUSE Tumbleweed x86_64. Other distributions are experimental. No beta has been released. Qt 6.12.1 blocks startup. The application reports version `0.9.0b1`.

Once a validated archive is available, use a fresh test account and the [archive verification instructions](docs/USER-GUIDE.md#your-first-scan). Multiple builds can share the same version label. Record the source commit or archive digest with any [tester feedback](docs/TESTER-FEEDBACK.md). Report security concerns [privately](SECURITY.md).

### Scan results

- Deep Scan offers 8-hour and 12-hour budgets and optional larger-file limits. Home follows other top-level targets. The default remains two hours.
- Home, Dashboard and activity identify ClamAV engine errors and output capture limits. Existing alerts keep priority.
- Directory scans check for nested Btrfs subvolumes, raise the ClamAV directory depth limit and flag incomplete coverage when mount or access checks fail.
- Deep Scan keeps discovered subvolumes in the original phase and suppresses misleading partial hit counts beside alerts.
- Startup analysis recognizes more command wrappers and distinguishes common lookup commands from launches.
- Debian package results explain which metadata remains unchecked. Partial package results show observed access restrictions.
- Baseline controls explain collection failures that prevent signing.
- A failed check leaves its own row marked **Not checked**. Other checks can continue.
- Deep Scan shares its time budget across three phases. Unused time carries forward.
- The dashboard distinguishes timeouts and interrupted ClamAV scans while keeping earlier alerts visible. A timeout can leave entire locations unscanned.
- ClamAV counts captured alert records separately from the sample displayed. A single file can trigger multiple records. Engine limits alone do not establish infection.
- An unreadable directory can leave coverage incomplete while other alerts retain unverified paths. Ambiguous filenames may be withheld. Verify paths independently before acting.

### Baselines and recovery

- ZeroTamper blocks baseline signing after cancellation, a detection, failed device or startup collection, unverifiable ClamAV alert evidence or an internal error that stops the malware check.
- Incomplete coverage alone does not block signing. Check the ClamAV row for timeouts, database load failures or an interrupted engine before trusting a snapshot.
- Folder restore creates private directories and files, including when the archive omits parent directory entries.
- Encrypted report export lets you choose a passphrase or a recipient key and protects existing files.

### Installation

The installer includes [third-party notices](THIRD_PARTY_NOTICES.md) and both GNU license texts. Qt dependencies are installed separately. ZeroTamper’s own code remains under the [MIT License](LICENSE).

### Known limitations

- The pinned Qt runtime blocks a public release. See the [security policy](SECURITY.md) and [release checklist](docs/RELEASE-CHECKLIST.md).
- Live administrator audits are disabled. Imported Lynis and AIDE reports describe a previous assessment.
- Access restrictions, engine limits and timeouts can leave files unchecked. Review the coverage details before drawing conclusions.

[Earlier build notes and test results](https://github.com/3v1l1/ZeroTamper/blob/802b0ce09c268f73de702610acd8d50101a4dcd4/RELEASE_NOTES.md) remain available in the project history.
