"""Public-build floor for CVE-2026-124650 on our pinned Qt 6.12 line."""
import re
from pathlib import Path

# Deliberately independent of __version__. Never extend on a version bump.
QT_EXCEPTION_VERSION = "0.9.0rc17"


def check_startup(version):
    """Only this explicitly reviewed local candidate may run below the floor."""
    try:
        check_runtime()
    except (ValueError, ImportError) as exc:
        if version != QT_EXCEPTION_VERSION:
            raise SystemExit('Public build blocked: ' + str(exc)) from exc
        return 'LOCAL EVALUATION | ' + str(exc)
    return None



def check_versions(qt, bindings, shiboken):
    if not all(isinstance(v, str) and re.fullmatch(r'6\.12\.[0-9]{1,4}', v)
               for v in (qt, bindings, shiboken)):
        raise ValueError("Unverified Qt version or release series. Review the dependency lock.")
    if int(qt.rsplit('.',1)[1]) < 2:
        raise ValueError("CVE-2026-124650 requires a patched Qt runtime. Local evaluation only.")
    if qt != bindings or qt != shiboken:
        raise ValueError("Qt, PySide6 and shiboken6 versions do not match.")


def check_runtime():
    import PySide6
    import shiboken6
    from PySide6.QtCore import qVersion
    check_versions(qVersion(), PySide6.__version__, shiboken6.__version__)
    return qVersion()


def check_lock(text, version):
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.startswith('#')]
    if len(lines) != 2:
        raise ValueError("Unexpected wheel lock.")
    for package in ('PySide6_Essentials', 'shiboken6'):
        pattern = re.escape(package+'=='+version) + r'\s+--hash=sha256:[a-f0-9]{64}'
        if sum(bool(re.fullmatch(pattern, line)) for line in lines) != 1:
            raise ValueError("Wheel pins and runtime must match exactly.")


if __name__ == '__main__':
    try:
        version = check_runtime()
        check_lock((Path(__file__).resolve().parents[1]/'requirements.txt').read_text(), version)
    except (ValueError, ImportError, OSError) as error:
        raise SystemExit('PUBLIC RELEASE BLOCKED | ' + str(error))
    print('PASS | Qt runtime and lock meet the CVE-2026-124650 release floor')
