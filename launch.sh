#!/usr/bin/env bash
# Start the installed copy with its isolated Python environment, regardless of the working directory.
set -euo pipefail
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd -- "$HOME"
exec "$base/.venv/bin/python" -I -c 'import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); runpy.run_module("zerotamper",run_name="__main__",alter_sys=True)' "$base" "$@"
