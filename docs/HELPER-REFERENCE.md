# Administrator helper reference

## Live administrator audits

> **Maintainer reference for helper-enabled builds only.** This build blocks live audits even with a matching helper. Skip these installation instructions and return to the [README](../README.md).

The GUI remains unprivileged. Manual Lynis/AIDE imports still work. Live audits require a working desktop polkit agent, `pkexec`, system-installed tools, and the separate fixed-command helper. **The instructions below are for maintainers and authorized validation only.** Do not run the GUI with sudo. Live audits do not request passwordless access, repair files or update the AIDE reference. Third-party engines and their administrator-controlled configuration must be trusted; network isolation is not enforced. The helper uses a private temporary directory, a single-run lock, a ten-minute engine timeout and a cancellation pipe. The unprivileged client enforces a combined authorization and execution deadline of 12 minutes for external audit engines and 3 minutes for protected integrity collection. Cancellation closes the helper input pipe and uses bounded process cleanup. If termination cannot be confirmed, the application reports a warning and rejects incomplete evidence. Dismiss any remaining desktop authentication prompt manually.

Privileged executable paths are checked for trusted ownership, permissions and symbolic-link targets. The administrator audit lock must be a private root-owned regular file with mode 0600. Concurrent administrator audits are rejected. The privileged helper uses bounded process-group termination, but termination of every descendant is not guaranteed.

The dedicated helper location is /usr/libexec/zerotamper/. Older installations may retain the previous helper in /usr/local/sbin/. Cross-distribution compatibility requires verification on each supported distribution. These protections do not constitute an independent security audit. The GUI displays an indeterminate progress indicator, not streaming output.

### Verified helper installation and upgrades

This client requires the [exact helper version](../zerotamper/live_audit.py) specified by `HELPER_VERSION`. The fixed engine arguments are unchanged. An older or modified helper is rejected before the authorization prompt. A missing or different response version also prevents importing the result. Manual imports work without this helper.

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
