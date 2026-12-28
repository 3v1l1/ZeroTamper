"""Unprivileged RPM verification for openSUSE Tumbleweed."""

import glob
import os
import sys
import stat
import tempfile
from pathlib import Path

from .malware import ScanCancelled
from .package_scope import Unowned, inspect_owners, select_packages
from .package_exec import run_bounded
from .package_integrity import (
    PACKAGE_NAME,
    parse_rpm_verification,
)
from .trusted_exec import (
    require_executable,
    find_executable,
    safe_environment,
    check_permissions,
)

DATABASE = "/usr/lib/sysimage/rpm"

RCFILES = (
    "/usr/lib/rpm/rpmrc",
    "/usr/lib/rpm/suse/rpmrc",
    "/etc/rpmrc",
)

MACROS = (
    "/usr/lib/rpm/macros",
    "/usr/lib/rpm/macros.d/macros.*",
    "/usr/lib/rpm/platform/%{_target}/macros",
    "/usr/lib/rpm/fileattrs/*.attr",
    "/usr/lib/rpm/suse/macros",
    "/etc/rpm/macros.*",
    "/etc/rpm/macros",
    "/etc/rpm/%{_target}/macros",
)


def check_system_path(path, *, optional=False, directory=False):
    """Conservatively require root-controlled plain paths."""

    path = Path(path)

    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Invalid system path.")

    current = Path("/")
    check_permissions(current.lstat())

    for index, part in enumerate(path.parts[1:], 1):
        current = current / part

        try:
            info = current.lstat()
        except FileNotFoundError:
            if optional:
                return False
            raise

        if stat.S_ISLNK(info.st_mode):
            raise ValueError(
                f"Symbolic link requires review: {current}"
            )

        check_permissions(info)

        final = index == len(path.parts) - 1

        if not final or directory:
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("Expected system directory.")
        elif not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected regular configuration file.")

    return True


MAX_DATABASE_ENTRIES = 256
MAX_DATABASE_DEPTH = 4


def validate_rpm_database():
    """Require a bounded, root-controlled RPM database tree."""

    check_system_path(DATABASE, directory=True)

    pending = [(Path(DATABASE), 0)]
    count = 0
    regular_files = 0

    while pending:
        directory, depth = pending.pop()

        with os.scandir(directory) as entries:
            for entry in entries:
                count += 1

                if count > MAX_DATABASE_ENTRIES:
                    raise ValueError(
                        "RPM database entry limit exceeded."
                    )

                if entry.is_symlink():
                    raise ValueError(
                        "Symbolic link in RPM database."
                    )

                if entry.is_dir(follow_symlinks=False):
                    if depth >= MAX_DATABASE_DEPTH:
                        raise ValueError(
                            "RPM database depth limit exceeded."
                        )

                    check_system_path(
                        entry.path, directory=True
                    )

                    pending.append(
                        (Path(entry.path), depth + 1)
                    )

                else:
                    check_system_path(entry.path)
                    regular_files += 1

    if not regular_files:
        raise ValueError("RPM database contains no regular files.")

    return count


def rpm_system_options():
    validate_rpm_database()

    for directory in (
        "/usr/lib/rpm",
        "/usr/lib/rpm/macros.d",
        "/usr/lib/rpm/platform",
        "/usr/lib/rpm/fileattrs",
        "/usr/lib/rpm/suse",
        "/etc/rpm",
    ):
        check_system_path(
            directory, optional=True, directory=True
        )

    rcfiles = [
        filename
        for index, filename in enumerate(RCFILES)
        if check_system_path(filename, optional=index != 0)
    ]

    check_system_path(MACROS[0])

    for pattern in MACROS:
        expanded = pattern.replace("%{_target}", "*")

        if glob.has_magic(expanded):
            for filename in sorted(glob.glob(expanded)):
                check_system_path(filename)
        else:
            check_system_path(expanded, optional=True)

    return [
        "--noplugins",
        "--rcfile", ":".join(rcfiles),
        "--macros", ":".join(MACROS),
        "--dbpath", DATABASE,
    ]



def _run_rpm(args, *, cancelled=lambda: False, timeout=30):
    if cancelled():
        raise ScanCancelled()

    rpm = require_executable("rpm")
    env_tool = require_executable("env")
    options = rpm_system_options()

    with tempfile.TemporaryDirectory(
        prefix="zerotamper-rpm-",
        dir="/tmp",
    ) as temporary:

        home = Path(temporary)
        config = home / ".config"
        config.mkdir(mode=0o700)

        environment = safe_environment()
        environment.update({
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(config),
        })

        return run_bounded(
            [
                env_tool,
                "-i",
                *[
                    f"{name}={value}"
                    for name, value in environment.items()
                ],
                rpm,
                *options,
                *args,
            ],
            cancelled=cancelled,
            timeout=timeout,
        )


CORE_PACKAGES = (
    "rpm",
    "glibc",
    "coreutils",
    "systemd",
    "pam",
    "libopenssl3",
    "util-linux",
    "polkit",
)

SECURITY_TOOLS = (
    "python3",
    f"python{sys.version_info.major}.{sys.version_info.minor}",
    "openssl",
    "ssh",
    "sshd",
    "sudo",
    "age",
    "clamscan",
    "aide",
    "lynis",
)

MAX_OWNERS = 3


def rpm_package_owners(executable, *, cancelled=lambda: False, audit=None):
    """Look up package owners and optionally retain tool trust evidence."""

    if cancelled():
        raise ScanCancelled()

    if audit is not None:
        return inspect_owners(executable, _owners_at, audit, cancelled)

    path = find_executable(executable)

    if path is None:
        return ()
    return _owners_at(path, cancelled=cancelled)


def _owners_at(path, *, cancelled):

    result = _run_rpm(
        [
            "-qf",
            "--qf", "%{NAME}\n",
            "--", path,
        ],
        cancelled=cancelled,
        timeout=5,
    )

    if (not result.incomplete and result.returncode == 1
            and not result.stderr
            and result.stdout == f"file {path} is not owned by any package\n".encode()):
        raise Unowned("No installed package owns the executable.")

    if (
        result.incomplete
        or result.returncode != 0
        or result.stderr
    ):
        raise ValueError("Package ownership query incomplete.")

    try:
        output = result.stdout.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid package ownership output.") from exc

    if not output.endswith("\n"):
        raise ValueError("Incomplete package ownership output.")

    names = output.splitlines()

    if not names or not all(
        PACKAGE_NAME.fullmatch(name) for name in names
    ):
        raise ValueError("Invalid package ownership output.")

    owners = tuple(sorted(set(names)))

    if len(owners) > MAX_OWNERS:
        raise ValueError("Package ownership limit exceeded.")

    return owners


def select_rpm_packages(*, cancelled=lambda: False):
    return select_packages(CORE_PACKAGES, SECURITY_TOOLS, rpm_package_owners, cancelled)


def verify_rpm_package(
    package, *, cancelled=lambda: False, timeout=30
):
    """Verify a selected installed package without remediation."""

    if not isinstance(package, str) or not PACKAGE_NAME.fullmatch(package):
        raise ValueError("Invalid package name.")

    if cancelled():
        raise ScanCancelled()

    try:
        execution = _run_rpm(
            [
                "-V",
                "--noscripts",
                "--nodeps",
                "--",
                package,
            ],
            cancelled=cancelled,
            timeout=timeout,
        )

        result = parse_rpm_verification(
            package,
            execution.returncode,
            execution.stdout,
            execution.stderr,
            incomplete=execution.incomplete,
        )

        if execution.reason:
            result["limitations"].append(execution.reason)

        return result

    except ScanCancelled:
        raise

    except (OSError, RuntimeError, ValueError) as exc:
        result = parse_rpm_verification(
            package, -1, b"", incomplete=True
        )

        result["limitations"].append(
            "RPM verification unavailable: " + ascii(str(exc))[:500]
        )

        return result
