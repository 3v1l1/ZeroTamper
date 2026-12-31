#!/usr/bin/env bash
# Headless verification of this extracted source tree. Does not update installed files.
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
if (( EUID == 0 )); then echo "Run as your regular desktop user."; exit 1; fi
export QT_QPA_PLATFORM=offscreen PYTHONDONTWRITEBYTECODE=1
unset PYTHONPATH PYTHONHOME
py=""
for p in "$PWD/.venv/bin/python" "${XDG_DATA_HOME:-$HOME/.local/share}/zerotamper/.venv/bin/python" "$(command -v python3)"; do
    if [[ -x "$p" ]] && "$p" -I -c 'import PySide6.QtWidgets,fcntl; assert hasattr(fcntl,"F_SEAL_WRITE")' >/dev/null 2>&1; then py=$p; break; fi
done
if [[ -z "$py" ]]; then
    echo "No compatible Python with PySide6 found. Install the pinned dependencies in a local .venv first."
    exit 2
fi
version=$("$py" -c 'from zerotamper import __version__; print(__version__)')
[[ $version =~ ^[0-9]+[.][0-9]+[.][0-9]+((rc|b)[0-9]+)?$ ]] || {
    echo "Invalid ZeroTamper version. Use X.Y.Z, X.Y.ZbN or X.Y.ZrcN." >&2
    exit 2
}
log=$(mktemp "$HOME/ZeroTamper-$version-tests.XXXXXXXX")
echo "Full log saved at $log"
echo "Using $py"
if [[ ${1:-} == --release ]]; then
    "$py" -m zerotamper.qt_release
else
    "$py" -m zerotamper.qt_release || echo "Local tests may continue. Release approval withheld."
fi
for s in *.sh tests/*.sh; do bash -n "$s"; done
(cd admin && sha256sum -c --strict HELPER-SHA256SUMS)
"$py" -c 'import sys,PySide6,zerotamper; print(sys.version, "Qt bindings",PySide6.__version__, "ZeroTamper", zerotamper.__version__, zerotamper.__file__)' | tee -a "$log"
status=0
timeout --kill-after=15s 20m "$py" -m unittest discover -s tests -v >>"$log" 2>&1 || status=$?
grep -E '^(Ran |OK|FAILED|FAIL:|ERROR:)|\.\.\. skipped ' "$log" || tail -n 15 "$log"
if [[ -n "${ZEROTAMPER_WHEELHOUSE:-}" ]]; then
    for s in tests/test_installer_security.sh tests/smoke_install.sh; do
        if timeout --kill-after=10s 10m bash "$s" >>"$log" 2>&1; then echo "$s passed"; else echo "$s failed"; status=1; fi
    done
else
    echo "Installer checks pending. No approved ZEROTAMPER_WHEELHOUSE configured."
fi
echo "Suite exit $status. Live engine and release authentication checks are separate."
if (( status != 0 )); then exit "$status"; fi
if [[ ${1:-} == --quick ]]; then
    echo 'Checking Quick Scan targets with ClamAV as the current user (five-minute engine budget).'
    "$py" -u - <<'PY'
import json
from zerotamper.malware import malware_targets, scan_clamav, scan_seconds
from zerotamper.dashboard_model import clamav_explanation
from zerotamper.trusted_exec import find_executable
targets, skipped = malware_targets('Quick')
result = scan_clamav(targets, lambda: False, lambda _: None,
                     timeout=scan_seconds('Quick'), skipped=skipped, mode='Quick')
run = result.get('clamav_run', {})
metrics = result.get('clamav_metrics', {})
reason = clamav_explanation(result)
if not run:
    reason = ('Trusted ClamAV unavailable.' if not find_executable('clamscan')
              else 'No eligible targets.' if not targets else 'No engine summary.')
print('--- Quick Scan summary ---')
print('ClamAV',result['status'],reason)
print('Engine diagnostics',json.dumps(run,sort_keys=True))
print('Scanned files',metrics.get('Scanned files'),'engine-reported hits',
      metrics.get('Infected files'),'errors',metrics.get('Total errors'))
print('--- End summary ---')
PY
fi
if [[ ${1:-} == --deep ]]; then
    echo "Starting a local Deep Scan as the current user. No privileged audit requested."
    "$py" -u - <<'PY' | tee -a "$log"
from PySide6.QtCore import QCoreApplication
from zerotamper.workers import Worker
from zerotamper.dashboard_reasons import coverage_reason
from zerotamper.dashboard_model import clamav_explanation
import json, time, threading
from zerotamper import __version__
app = QCoreApplication([])
reports = []
worker = Worker(None, None, 'Deep')
worker.result.connect(reports.append)
worker.failure.connect(lambda _: print('Deep worker failed'))
worker.cancelled.connect(lambda: print('Deep worker cancelled'))
worker.progress.connect(lambda stage: print(stage) if stage.startswith(('Core • ', 'ClamAV • phase ')) else None)
# Run synchronously on this terminal, with no GUI or baseline.
done = threading.Event()
def heartbeat():
    started = time.monotonic()
    while not done.wait(60):
        print('Deep Scan still running, elapsed minutes', int((time.monotonic()-started)/60))
threading.Thread(target=heartbeat, daemon=True).start()
try:
    worker.run()
finally:
    done.set()
if len(reports) != 1:
    raise SystemExit('No completed report')
report = reports[0]
if report.get('scan_mode') != 'Deep' or report.get('app_version') != __version__:
    raise SystemExit('Unexpected report mode or version')
print('Deep worker completed', __version__, report['completed_at'])
rows = report['findings']
for item in rows:
    print(ascii(item['name']), ascii(item['status']), coverage_reason(item) or '')
    if item["name"] == "Package integrity" and item.get("package_integrity"):
        from zerotamper.dashboard_model import package_dashboard_view
        view = package_dashboard_view(item)
        if view:
            print(view["summary"])
engine, = [item for item in rows if item['name'] == 'ClamAV malware scan']
metrics = engine.get('clamav_metrics', {})
run = engine.get('clamav_run', {})
print('ClamAV', clamav_explanation(engine) or engine['status'])
print('Engine diagnostics', json.dumps(run, sort_keys=True))
if not metrics:
    print('Whole-scan counts unavailable. Check partial counts and retained alerts above.')
else:
    print('Scanned files', metrics.get('Scanned files'), 'engine-reported infected count',
      metrics.get('Infected files'), 'errors', metrics.get('Total errors'))
if run.get('outcome') not in ('finished', 'finished_with_errors'):
    raise SystemExit('CHECK | ClamAV completion unconfirmed. Review locally before release.')
print('Engine summary received. Review alerts and coverage separately.')
PY
fi
