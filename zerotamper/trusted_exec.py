"""Trusted system executable discovery and subprocess environments."""

import os
import re
import stat
from pathlib import Path
from collections import deque


SYSTEM_DIRS = (
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
)

SYSTEM_PATH = ":".join(SYSTEM_DIRS)


def check_permissions(info):
    if info.st_uid != 0:
        raise ValueError("Path is not root-owned.")

    if info.st_mode & 0o022:
        raise ValueError("Path is group or world writable.")


def trusted_path(path):
    """Validate executable and all traversed path components."""

    path = Path(path)

    if not path.is_absolute():
        raise ValueError("An absolute executable path is required.")

    root = Path("/")
    check_permissions(root.stat())

    current = root
    pending = deque(path.parts[1:])
    links = 0

    while pending:
        part = pending.popleft()

        if part in ("", "."):
            continue

        if part == "..":
            current = current.parent
            continue

        candidate = current / part
        info = candidate.lstat()

        if stat.S_ISLNK(info.st_mode):
            if info.st_uid != 0:
                raise ValueError("Untrusted symbolic link.")

            links += 1

            if links > 40:
                raise ValueError("Too many symbolic links.")

            target = Path(os.readlink(candidate))

            if target.is_absolute():
                current = root
                parts = target.parts[1:]
            else:
                parts = target.parts

            pending.extendleft(reversed(parts))
            continue

        check_permissions(info)

        if pending and not stat.S_ISDIR(info.st_mode):
            raise ValueError("Invalid executable ancestor.")

        current = candidate

    info = current.lstat()

    check_permissions(info)

    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Executable must be a regular file.")

    if not info.st_mode & 0o111:
        raise ValueError("File is not executable.")

    if not os.access(current, os.X_OK):
        raise ValueError("Executable is not accessible.")

    return str(current)


def find_executable(name):
    """Search only fixed system directories, never the user's PATH."""

    if not isinstance(name, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.+-]*", name
    ):
        raise ValueError("Invalid executable name.")

    for directory in SYSTEM_DIRS:
        try:
            candidate = Path(directory) / name
            trusted_path(candidate)
            # Multi-call binaries dispatch on the name used to invoke them.
            return str(candidate)
        except (OSError, ValueError):
            continue

    return None


def require_executable(name):
    result = find_executable(name)

    if result is None:
        raise RuntimeError(
            f"{name}: trusted system executable unavailable."
        )

    return result


def safe_environment():
    """Construct a minimal environment without inherited variables."""

    return {
        "PATH": SYSTEM_PATH,
        "LANG": "C",
        "LC_ALL": "C",
        "SYSTEMD_COLORS": "0",
        "SYSTEMD_PAGER": "cat",
        "SYSTEMD_PAGERSECURE": "1",
    }


def trusted_argv(args):
    if not isinstance(args, (list, tuple)) or not args:
        raise ValueError("Expected a nonempty argument list.")

    argv = list(args)
    executable = os.fspath(argv[0])

    if os.path.isabs(executable):
        # Revalidate the full chain at launch, retaining the alias as argv[0].
        trusted_path(executable)
        argv[0] = executable
    else:
        argv[0] = require_executable(executable)

    return argv


def trusted_run(args, **kwargs):
    import subprocess

    if kwargs.get("shell") or kwargs.get("executable") is not None:
        raise ValueError("Executable overrides are forbidden.")

    kwargs["env"] = safe_environment()

    return subprocess.run(trusted_argv(args), **kwargs)


def trusted_popen(args, **kwargs):
    import subprocess

    if kwargs.get("shell") or kwargs.get("executable") is not None:
        raise ValueError("Executable overrides are forbidden.")

    kwargs["env"] = safe_environment()

    return subprocess.Popen(trusted_argv(args), **kwargs)

