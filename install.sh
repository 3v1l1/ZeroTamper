#!/usr/bin/env bash
# Install for the current desktop user. Set ZEROTAMPER_WHEELHOUSE to use local wheels.
set -euo pipefail
umask 077
if (( EUID == 0 )); then echo 'Run as your ordinary desktop user, not root.' >&2; exit 1; fi
src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
data=${XDG_DATA_HOME:-$HOME/.local/share}
# Desktop Exec quoting: support ordinary absolute paths, including spaces.
if [[ $data != /* || $data =~ [^a-zA-Z0-9_./\ -] ]]; then echo 'Unsupported XDG data directory path.' >&2; exit 1; fi
app="$data/zerotamper"
desktop="$data/applications/zerotamper.desktop"
for f in "$app" "$desktop"; do
    if [[ -e $f || -L $f ]]; then echo "Already exists: $f. Uninstall the previous packaged build first." >&2; exit 1; fi
done
command -v python3 >/dev/null || { echo 'Python 3 is required.' >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || { echo 'Python 3.10 or later is required.' >&2; exit 1; }
python3 -I - <<'PYCOMPAT'
import os
import platform
import sys

if (
    sys.platform != "linux"
    or platform.machine() != "x86_64"
    or sys.implementation.name != "cpython"
    or not (3, 10) <= sys.version_info[:2] < (3, 16)
):
    raise SystemExit(
        "Approved dependency lock requires Linux x86_64 "
        "and CPython 3.10-3.15."
    )

try:
    libc = os.confstr("CS_GNU_LIBC_VERSION") or ""
    version = tuple(map(int, libc.split()[1].split(".")))
except (OSError, ValueError, IndexError):
    raise SystemExit("Unable to verify glibc compatibility.")

if not libc.startswith("glibc ") or version < (2, 34):
    raise SystemExit("Approved wheels require glibc 2.34 or later.")

print("PASS: Approved dependency platform")
PYCOMPAT

mkdir -p -- "$data/applications"
mkdir -- "$app"
desktop_created=0
cleanup() { local rc=$?; if (( rc != 0 )); then if (( desktop_created )); then rm -f -- "$desktop"; fi; rm -rf -- "$app"; fi; }
trap cleanup EXIT
# Route catchable interruptions through the same cleanup as other failures.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -- "$app/zerotamper"
for f in "$src"/zerotamper/*.py "$src"/zerotamper/zerotamper.svg; do
    [[ -f "$f" && ! -L "$f" ]] || { echo "Invalid application file: $f" >&2; exit 1; }
    install -m 600 -- "$f" "$app/zerotamper/"
done
install -m 700 -- "$src/launch.sh" "$src/uninstall.sh" "$app/"
install -m 600 -- "$src/requirements.txt" "$app/requirements.txt"
install -m 600 -- "$src/LICENSE" "$src/THIRD_PARTY_NOTICES.md" "$app/"
mkdir -- "$app/LICENSES"
for license in LGPL-3 GPL-3; do
    file="$src/LICENSES/$license.txt"
    [[ -f "$file" && ! -L "$file" && -s "$file" ]] || { echo "Missing or invalid license: $license" >&2; exit 1; }
    install -m 600 -- "$file" "$app/LICENSES/"
done
printf 'Qt, PySide6 and Shiboken use LGPLv3. See %s/THIRD_PARTY_NOTICES.md and LICENSES/.\n' "$app"
python3 -m venv "$app/.venv"
pip_source=(--index-url https://pypi.org/simple)

if [[ -n ${ZEROTAMPER_WHEELHOUSE:-} ]]; then
    if [[ $ZEROTAMPER_WHEELHOUSE != /* || ! -d $ZEROTAMPER_WHEELHOUSE ]]; then
        echo 'Invalid offline wheelhouse directory.' >&2
        exit 1
    fi

    pip_source=(--no-index --find-links "$ZEROTAMPER_WHEELHOUSE")
fi

PIP_CONFIG_FILE=/dev/null "$app/.venv/bin/python" -I -m pip \
    --isolated --disable-pip-version-check install \
    --no-cache-dir --only-binary=:all: --require-hashes \
    "${pip_source[@]}" -r "$app/requirements.txt"

"$app/.venv/bin/python" -I -m pip check
"$app/.venv/bin/python" -I -c 'from PySide6.QtWidgets import QApplication; print("Qt dependency import OK")'
"$app/.venv/bin/python" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import zerotamper.scanner, zerotamper.live_audit, zerotamper.dashboard, zerotamper.dashboard_model, zerotamper.trusted_exec; print("Application module imports OK")' "$app"
printf '%s\n' 'ZeroTamper installed by install.sh' > "$app/.zerotamper-install"
# noclobber prevents silently replacing an existing desktop shortcut.
( set -o noclobber; cat > "$desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=ZeroTamper
Comment=Local device integrity and file security toolkit
Exec="$app/launch.sh"
Icon=$app/zerotamper/zerotamper.svg
Terminal=false
Categories=Utility;Security;
StartupNotify=true
DESKTOP
)
desktop_created=1
if command -v desktop-file-validate >/dev/null; then desktop-file-validate "$desktop"; fi
trap - EXIT HUP INT TERM
printf '\nInstalled: %s\nOpen ZeroTamper from the application menu.\nDirect launch: %s/launch.sh\n' "$app" "$app"
