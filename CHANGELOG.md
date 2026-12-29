# Changelog

## Unreleased

ZeroTamper is available for local evaluation on Linux. No public beta has been released.

### Scan results

- Directory scans check for nested Btrfs subvolumes, raise the ClamAV directory depth limit and flag incomplete coverage when mount or access checks fail.
- Deep Scan keeps discovered subvolumes in the original phase and suppresses misleading partial hit counts beside alerts.
- Startup analysis recognizes more command wrappers and distinguishes common lookup commands from launches.
- Debian package results explain which metadata remains unchecked. Partial package results show observed access restrictions.
- Baseline controls explain collection failures that prevent signing.

- A failed check leaves its own row marked **Not checked**. Other checks can continue.
- Deep Scan shares its time budget across three phases. A later timeout keeps earlier alerts visible.
- The dashboard identifies detected files separately from files that exceed scanner limits.

### Baselines and recovery

- ZeroTamper blocks baseline signing after failed startup or device collection, unreadable malware alert evidence, cancellation or a detection.
- Folder restore creates private directories and files, including when the archive omits parent directory entries.
- Encrypted report export lets you choose a passphrase or a recipient key and protects existing files.

### Known limitations

- The pinned Qt runtime blocks a public release. See the [security policy](SECURITY.md) and [release checklist](docs/RELEASE-CHECKLIST.md).
- Live administrator audits are disabled. Imported Lynis and AIDE reports describe a previous assessment.
- Access restrictions, engine limits and timeouts can leave files unchecked. Review the coverage details before drawing conclusions.

[Earlier build notes and test results](https://github.com/3v1l1/ZeroTamper/blob/802b0ce09c268f73de702610acd8d50101a4dcd4/RELEASE_NOTES.md) remain available in the project history.
