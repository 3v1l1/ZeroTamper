#!/usr/bin/env bash
# Check the installation marker before asking to remove the app directory and its shortcut.
set -euo pipefail
if (( EUID == 0 )); then echo 'Do not run as root.' >&2; exit 1; fi
data=${XDG_DATA_HOME:-$HOME/.local/share}
if [[ $data != /* || $data =~ [^a-zA-Z0-9_./\ -] ]]; then echo 'Unsupported XDG data directory path.' >&2; exit 1; fi
app="$data/zerotamper"
desktop="$data/applications/zerotamper.desktop"
if [[ -L $app || ! -f $app/.zerotamper-install ]] || ! grep -Fxq 'ZeroTamper installed by install.sh' "$app/.zerotamper-install"; then echo 'No matching packaged installation found.' >&2; exit 1; fi
printf 'Close ZeroTamper first. Remove %s and its desktop shortcut?\nAny data manually stored inside the installation directory will also be removed. [y/N] ' "$app"
read -r reply
[[ $reply == y || $reply == Y ]] || exit 0
if [[ -f $desktop ]] && grep -Fxq "Exec=\"$app/launch.sh\"" "$desktop"; then rm -- "$desktop"; fi
rm -rf -- "$app"
echo 'ZeroTamper uninstalled. Files outside its installation directory were not removed.'
