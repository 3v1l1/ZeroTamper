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
rc=0

HOME="$test_dir/home" \
XDG_CONFIG_HOME="$test_dir/config" \
XDG_CACHE_HOME="$test_dir/cache" \
QT_QPA_PLATFORM=offscreen \
timeout --kill-after=5s 8s bash "$app/launch.sh" \
> "$test_dir/launch.log" 2>&1 || rc=$?

if [[ "$rc" != 124 ]] || grep -q 'Traceback' "$test_dir/launch.log"; then
    cat "$test_dir/launch.log"
    echo "FAIL: Application startup"
    exit 1
fi

echo "PASS: Application startup smoke test"

echo "===== UNINSTALLATION ====="
touch "$test_dir/preserve-me"
printf 'y\n' | bash "$app/uninstall.sh"

test ! -e "$app"
test ! -e "$XDG_DATA_HOME/applications/zerotamper.desktop"
test -f "$test_dir/preserve-me"

echo "PASS: Uninstallation verified"
echo "PASS: ALL INSTALLER TESTS COMPLETED"
