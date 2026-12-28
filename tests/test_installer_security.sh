#!/usr/bin/env bash
set -euo pipefail
umask 077

src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)

wheelhouse="${ZEROTAMPER_WHEELHOUSE:?Set the approved wheelhouse first}"

[[ "$wheelhouse" == /* && -d "$wheelhouse" ]]

lab=$(mktemp -d /tmp/zerotamper-installer-security.XXXXXXXX)
trap 'rm -rf -- "$lab"' EXIT

expect_failure() {
    local label="$1"
    local data="$2"
    local wheels="$3"
    local expected="$4"

    if XDG_DATA_HOME="$data" \
        ZEROTAMPER_WHEELHOUSE="$wheels" \
        bash "$src/install.sh" > "$lab/$label.log" 2>&1
    then
        echo "FAIL: $label unexpectedly succeeded"
        exit 1
    fi

    if ! grep -Fqi "$expected" "$lab/$label.log"; then
        cat "$lab/$label.log"
        echo "FAIL: Unexpected failure reason"
        exit 1
    fi

    echo "PASS: $label rejected"
}

assert_no_installation() {
    local data="$1"

    test ! -e "$data/zerotamper"
    test ! -L "$data/zerotamper"
    test ! -e "$data/applications/zerotamper.desktop"
    test ! -L "$data/applications/zerotamper.desktop"

    echo "PASS: No partial installation remains"
}

echo "===== MISSING WHEELHOUSE ====="

expect_failure \
    missing-wheelhouse \
    "$lab/missing-data" \
    "$lab/nonexistent" \
    "Invalid offline wheelhouse"

assert_no_installation "$lab/missing-data"

echo "===== EMPTY WHEELHOUSE ====="

mkdir "$lab/empty"

expect_failure \
    empty-wheelhouse \
    "$lab/empty-data" \
    "$lab/empty" \
    "No matching distribution found"

assert_no_installation "$lab/empty-data"

echo "===== TAMPERED DEPENDENCY ====="

mkdir "$lab/tampered"

cp -- "$wheelhouse"/*.whl "$lab/tampered/"

shopt -s nullglob
wheels=("$lab/tampered"/shiboken6-*.whl)

test "${#wheels[@]}" -eq 1

printf 'ZEROTAMPER-INSTALLER-TEST' >> "${wheels[0]}"

expect_failure \
    tampered-wheel \
    "$lab/tampered-data" \
    "$lab/tampered" \
    "DO NOT MATCH THE HASHES"

assert_no_installation "$lab/tampered-data"

echo "===== EXISTING INSTALLATION PROTECTION ====="

data="$lab/existing-data"

mkdir -p "$data/zerotamper"

printf 'preserve this file\n' > "$data/zerotamper/preserve.txt"

expect_failure \
    existing-installation \
    "$data" \
    "$wheelhouse" \
    "Already exists"

test "$(cat "$data/zerotamper/preserve.txt")" = "preserve this file"

echo "PASS: Existing installation preserved"

echo "===== EXISTING DESKTOP SHORTCUT PROTECTION ====="

data="$lab/desktop-data"

mkdir -p "$data/applications"

printf 'existing desktop entry\n' \
    > "$data/applications/zerotamper.desktop"

expect_failure \
    existing-desktop \
    "$data" \
    "$wheelhouse" \
    "Already exists"

test "$(cat "$data/applications/zerotamper.desktop")" \
    = "existing desktop entry"

test ! -e "$data/zerotamper"

echo "PASS: Existing desktop shortcut preserved"

echo "===== ALL INSTALLER SECURITY TESTS PASSED ====="
