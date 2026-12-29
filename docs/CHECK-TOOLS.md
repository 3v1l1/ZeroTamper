# Check installed tools on Linux

Run as your usual user. This check lists commands visible to the terminal. It installs nothing. It cannot confirm that ZeroTamper trusts the paths, that signature data is current or that a feature works end to end.

```bash
for tool in bash python3 sha256sum tar gzip install clamscan freshclam age age-keygen openssl prlimit mokutil ss systemctl lsusb last env; do
    command -v "$tool" || printf 'Missing from PATH: %s\n' "$tool"
done
python3 -I -c 'import platform, venv, ensurepip; print(platform.machine(), platform.libc_ver(), platform.python_implementation(), platform.python_version(), "bundled pip", ensurepip.version())'
if command -v clamscan >/dev/null; then clamscan --version; fi
```

Read the [requirements](USER-GUIDE.md#what-to-install-first) before installing anything. A missing optional utility affects its associated feature. An ensurepip error warrants checking your distribution’s Python virtual environment support. After setup, open **Tools** in ZeroTamper for the app’s own availability check. Administrator audit engines and hardware-specific GPU tools are excluded from this list.

## Distribution-specific checks

Use the block for your distribution in [the user guide](USER-GUIDE.md#install-packages-for-your-distribution). Only check your own system’s package manager.

| Distribution | Check installed packages | Package integrity in this build |
|---|---|---|
| openSUSE Tumbleweed | `rpm -q clamav age openssl mokutil` | RPM |
| Fedora | `rpm -q clamav clamav-freshclam age openssl mokutil` | Fedora profile pending |
| Debian and Ubuntu | `dpkg-query -W clamav clamav-freshclam age openssl mokutil python3-venv` | Experimental dpkg |
| Arch Linux | `pacman -Q clamav age openssl mokutil` | Experimental pacman |

Package names can vary by distribution release. Use your configured distribution repositories. If a package is unavailable, check its name and repository before proceeding.

## Package references

- [openSUSE packages](https://software.opensuse.org/)
- [Fedora FreshClam](https://packages.fedoraproject.org/pkgs/clamav/clamav-freshclam/) and [age](https://packages.fedoraproject.org/pkgs/age/age/)
- [Debian FreshClam](https://packages.debian.org/trixie/clamav-freshclam)
- [Ubuntu FreshClam](https://packages.ubuntu.com/noble/clamav-freshclam) and [age](https://packages.ubuntu.com/noble/age)
- [Arch Linux ClamAV](https://archlinux.org/packages/extra/x86_64/clamav/) and [age](https://archlinux.org/packages/extra/x86_64/age/)
