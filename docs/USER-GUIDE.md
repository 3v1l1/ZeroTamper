# ZeroTamper user guide

**Development build · Local evaluation only · Linux x86_64**

[Download the PDF](ZeroTamper-User-Guide.pdf)

## What to install first

Use this build on a trusted test desktop. Public beta is blocked while this build uses Qt 6.12.1. Add the tools for the features you plan to test. ZeroTamper can open without ClamAV or age. [Choose your distribution](#install-packages-for-your-distribution).

**Test coverage** — the automated suite runs headlessly on Ubuntu, Debian, Fedora, Arch Linux and openSUSE Tumbleweed. Desktop and hardware support require separate testing.

### Required for setup

Use a graphical Linux x86_64 desktop with glibc 2.34 or newer, CPython 3.10–3.15, venv and pip in the virtual environment. For the commands in this guide, have Bash, GNU coreutils (including sha256sum), tar and gzip available.

**Installed automatically** — install.sh creates a private Python environment and installs PySide6-Essentials and shiboken6, both pinned to 6.12.1. Setup needs internet access to PyPI or an approved local directory of packages set via ZEROTAMPER_WHEELHOUSE.

### Recommended for the first scan and encrypted reports

**Malware checks** — ClamAV provides clamscan. Download current signature databases before scanning. Use FreshClam for updates. Check clamscan --version for a database version and date. On supported systems, review automatic updates in Settings.

**Encryption** — age encrypts and decrypts reports and files. Use age-keygen for age keys. For folder operations, also have GNU tar, gzip and prlimit available.

**Signed baselines** — use OpenSSL 3 for signing and verification. Keep signing keys separate from age encryption keys.

### Other checks

**System inventory** — mokutil checks Secure Boot. The app uses ss for sockets, systemctl for services, lsusb for USB devices and last for login history. NVIDIA GPU sampling can use nvidia-smi. Package checks use env, prlimit and the applicable package tools (rpm, dpkg or pacman).

**Administrator audits** — This build disables live checks even with an existing helper. After a scan, use Audit to import historical Lynis (.dat) and AIDE (.json) reports.

> After installation, open Tools in the sidebar to see which utilities ZeroTamper can use. A missing tool can leave a check pending. An available tool can still lack data or permission.

## Install packages for your distribution

Choose one distribution. Install Python first, then the optional tools for scanning, encryption, signing and Secure Boot.

### openSUSE Tumbleweed  /  zypper

The primary desktop test platform is openSUSE Tumbleweed. FreshClam comes with ClamAV.

```bash
sudo zypper install python3 python3-pip
sudo zypper install clamav age openssl mokutil
```

### Fedora  /  dnf

Package integrity checks on Fedora are pending even with rpm installed.

```bash
sudo dnf install python3 python3-pip
sudo dnf install clamav clamav-freshclam age openssl mokutil
```

### Debian and Ubuntu  /  apt

Include python3-venv. On Ubuntu, age is in the Universe repository.

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip
sudo apt install clamav clamav-freshclam age openssl mokutil
```

### Arch Linux  /  pacman

Review the full system upgrade requested by -Syu. ClamAV includes FreshClam.

```bash
sudo pacman -Syu --needed python python-pip
sudo pacman -S --needed clamav age openssl mokutil
```

### Before you continue

Run **python3 --version** and confirm Python 3.10–3.15. For malware checks, run **clamscan --version** and look for a database version and date. If missing, update the signatures with your distribution’s FreshClam service before scanning.

> Run the ZeroTamper [installer](#your-first-scan) as your ordinary user, without sudo.

## Your first scan

ZeroTamper checks selected parts of a Linux device for changes and signs of malware. Start with a Quick Scan. You can do this without a baseline or administrator access.

### Before you start

Use a test account on a trusted desktop. The evaluation archive is unsigned. Qt 6.12.1 has a known font-loading issue (CVE-2026-124650). Avoid untrusted fonts. Keep administrator audits disabled, even if a helper from an earlier build is present.

### 1. Check the download

Use the maintainer’s evaluation archive. GitHub’s automatic source downloads have different checksums. Compare all 64 characters with the digest supplied independently by the maintainer for this exact archive. Stop if you cannot verify it. A matching digest alone does not identify the publisher.

```bash
cd ~/Downloads &&
printf "Archive filename: " && read -r archive &&
sha256sum -- "$archive"
```

### 2. Install in a fresh account

After verifying the digest, continue in the same terminal as your ordinary user. Never run install.sh or the app with sudo.

```bash
work=$(mktemp -d "$HOME/ZeroTamper-source.XXXXXXXX") &&
tar -xzf "$archive" -C "$work" &&
cd "$work"/ZeroTamper-*/ && bash install.sh
```

Different builds can share a sidebar version. If ZeroTamper is already installed, use a fresh test account for the verified archive. The installer refuses to overwrite an existing installation or shortcut.

### 3. Run and review

Open ZeroTamper from the application menu. On **Home**, select **Quick Scan** and click **Scan Device**. When it finishes, open **Dashboard**. Review detections first, then warnings and gaps. Save any report you need before starting another scan.

> The completion count shows how many checks returned results. It cannot tell you how safe the device is.

## Choose the right scan

The scan mode controls what ClamAV inspects. All three modes also run core device checks. A completed scan can still leave files unexamined.

### Quick Scan

Use this for a first look. It covers selected user startup and executable folders, plus recent files in supported Downloads folders. It selects up to 100 top-level regular files per Downloads folder from the last seven days. The engine budget is five minutes.

### Custom Scan

Choose a particular file or directory. This is useful for an older download, a separate mounted location or a folder missed by another scan. The engine budget is 30 minutes. The app rejects unrestricted root scans and unsupported symbolic links.

### Deep Scan

Use this for broader coverage and selected package checks. Under **Settings**, choose a ClamAV budget of 30 or 60 minutes, or 2, 4, 8 or 12 hours. The default is 120 minutes. System and package checks take additional time.

Home comes last among top-level targets. If the final phase times out, ClamAV may never reach home. Use Custom Scan for priority folders.

**Inspect larger files** raises Deep Scan limits to 256 MiB per file and 512 MiB including extracted content per input. This can use more time, memory and disk. Other limits still apply. Save preferences to opt in.

Directory scans include accessible Btrfs subvolumes and snapshots. Nested mounts are excluded. Changes during a scan can affect coverage.

### If you need to stop

Choose **Cancel Scan** and wait for the controls to return. Review any alerts already collected. Run a smaller Custom Scan for a location that needs attention. A cancelled run cannot provide a trusted baseline.

### If a location was skipped

Open **Technical view** and **View original evidence**. Check the selected paths, excluded mounts, file access problems and signature freshness. Do not change system permissions simply to improve the completion count.

> More time can help a timeout. It cannot raise a file-size limit or resolve missing permissions.

## Read the dashboard

Select a row under **Security Checks**. The details explain what happened and what to do next. Compare the explanation with the original evidence before acting.

### Detection

Read the signature and check the coverage details. Counts refer to alert records. One file can trigger several alerts and the list may show only a sample. Paths can be unverified or withheld. Verify the file independently before acting. ZeroTamper never quarantines or deletes it automatically.

### Review needed

A reported change, unusual setting or inspection limit deserves attention. For example, if you intentionally disabled Secure Boot, the warning describes that configuration. Check the evidence before changing firmware settings.

### Not checked

A **Partial check** ran but left gaps. A check without a verdict provides no assurance. **Needs baseline** requires a trusted comparison. **Deep Scan only** requires a broader scan. **Audit required** indicates that an external report can be imported. **Disabled** means the check cannot run in this build.

### No finding, no change or information

**No finding** applies to the inspected scope. **No change** refers to a comparison with a reference. **Information** provides context, such as listening sockets, without assigning a threat verdict.

### Example from testing · A 405 MiB installer ISO

ClamAV read the ISO but reported zero bytes scanned, zero infected files and one error. The evidence included **MaxFileSize**. The correct conclusion is that inspection was incomplete. Neither infection nor a clean result was established.

To check the download separately, verify the publisher’s signed checksum for that exact snapshot. Compare the digest in **Vault → Calculate / Verify SHA-256**. A matching checksum does not inspect the files inside the image.

> If a scan lists several files, a size warning alone cannot explain every error. Check for separate read or access problems.

## Baselines, reports and privacy

Signing identifies the key used for a baseline. Encryption keeps report contents private.

### Use an existing reference

Use **Baseline → Load signed baseline** with the file and trusted public key. Verify the fingerprint independently. Resolve identity, age and replacement warnings, then rescan.

### Create a reference only on a trusted device

Choose **Baseline → Generate signing key pair**. Protect the private key and keep a backup outside the app folder. Review all findings. Only sign a state you independently trust. Choose **Create signed baseline**, then select the key and a new destination. Keep older signed files intact.

ZeroTamper blocks signing after cancellation, a detection, device or startup collection failure, unverifiable alert evidence or an internal error that stops the malware check.

> A ClamAV timeout, database load failure or interrupted engine can still leave signing available. Review the ClamAV row and coverage before signing, even if Home says “Scan completed”.

### Save and reopen a private report

With age installed, use **Dashboard → Export report → Encrypt report (.age)**. Choose a passphrase or verified recipient key. Save to a new path outside the app folder.

Use **Vault → Decrypt file** to recover the report to a new filename. Keep the recovered plaintext private. Folder restore uses private permissions (0700 for folders and 0600 for files) and drops executable bits. An encrypted snapshot from Vault does not replace a signed baseline.

### Share only what is needed

Reports can contain usernames, file paths, login history and network addresses. For private feedback, send the app version, scan mode and a redacted example. The optional VirusTotal lookup sends a file hash through your browser after confirmation.

> To uninstall, close the app and back up the installation folder. Run **bash uninstall.sh** from the extracted source to remove the installation and shortcut.
