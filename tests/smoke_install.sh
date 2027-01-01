#!/usr/bin/env bash
set -euo pipefail

src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
test_dir=$(mktemp -d /tmp/zerotamper-smoke.XXXXXX)
trap 'rm -rf -- "$test_dir"' EXIT

export XDG_DATA_HOME="$test_dir/data"

echo "===== FRESH INSTALLATION ====="
bash "$src/install.sh"

app="$XDG_DATA_HOME/zerotamper"

echo "===== PACKAGE COMPLETENESS ====="
for file in "$src"/zerotamper/*.py "$src"/zerotamper/*.svg; do
    cmp "$file" "$app/zerotamper/$(basename "$file")"
done
echo "PASS: All application modules installed correctly"

cmp "$src/LICENSE" "$app/LICENSE"
cmp "$src/THIRD_PARTY_NOTICES.md" "$app/THIRD_PARTY_NOTICES.md"
for license in LGPL-3 GPL-3; do
    test -s "$app/LICENSES/$license.txt"
    cmp "$src/LICENSES/$license.txt" "$app/LICENSES/$license.txt"
done
echo "PASS: Licensing documents installed correctly"

echo "===== GUI STARTUP ====="
mkdir -p "$test_dir/home"
# Determine the expected behavior independently of the launcher. Only the
# reviewed beta with the exact blocked runtime may pass by refusing startup.
cmp "$src/requirements.txt" "$app/requirements.txt"
expected=$("$app/.venv/bin/python" -I - "$app" <<'PYTHON'
import sys
from pathlib import Path

import PySide6
import shiboken6
from PySide6.QtCore import qVersion

app = Path(sys.argv[1])
sys.path.insert(0, str(app))
from zerotamper import __version__, qt_release

qt_release.check_lock((app / "requirements.txt").read_text(), qVersion())
try:
    qt_release.check_runtime()
except ValueError as exc:
    versions = (qVersion(), PySide6.__version__, shiboken6.__version__)
    if (__version__ != "0.9.0b1" or versions != ("6.12.1",) * 3
            or str(exc) != "CVE-2026-124650 requires a patched Qt runtime. Local evaluation only."):
        raise
    print("Public build blocked: " + str(exc))
else:
    print("startup")
PYTHON
)
rc=0

HOME="$test_dir/home" \
XDG_CONFIG_HOME="$test_dir/config" \
XDG_CACHE_HOME="$test_dir/cache" \
QT_QPA_PLATFORM=offscreen \
timeout --kill-after=5s 8s bash "$app/launch.sh" \
> "$test_dir/launch.log" 2>&1 || rc=$?

if [[ "$expected" == startup ]]; then
    if [[ "$rc" != 124 ]] || grep -qE 'Traceback|Public build blocked:' "$test_dir/launch.log"; then
        cat "$test_dir/launch.log"
        echo "FAIL: Application startup"
        exit 1
    fi
    echo "PASS: Application startup smoke test"
else
    if [[ "$rc" != 1 ]] || ! printf '%s\n' "$expected" | cmp -s - "$test_dir/launch.log"; then
        cat "$test_dir/launch.log"
        echo "FAIL: Expected the installed beta to refuse the unpatched Qt runtime"
        exit 1
    fi
    echo "PASS: Installed beta refused unpatched Qt. GUI startup and public release remain blocked."
fi

echo "===== UNINSTALLATION ====="
touch "$test_dir/preserve-me"
printf 'y\n' | bash "$app/uninstall.sh"

test ! -e "$app"
test ! -e "$XDG_DATA_HOME/applications/zerotamper.desktop"
test -f "$test_dir/preserve-me"

echo "PASS: Uninstallation verified"
echo "PASS: ALL INSTALLER TESTS COMPLETED"
