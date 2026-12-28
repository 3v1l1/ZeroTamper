"""Read-only Arch package integrity backend."""

import os
import re
import tempfile
from pathlib import Path

from .malware import ScanCancelled
from .package_scope import Unowned, inspect_owners, select_packages
from .package_exec import run_bounded
from .pacman_integrity import (
    ARCH_PACKAGE,
    parse_pacman_verification,
)
from .rpm_adapter import check_system_path
from .trusted_exec import (
    require_executable,
    find_executable,
    safe_environment,
)

DATABASE = "/var/lib/pacman"

CORE_PACKAGES = (
    "pacman",
    "glibc",
    "coreutils",
    "systemd",
    "pam",
    "openssl",
    "util-linux",
    "util-linux-libs",
    "python",
    "polkit",
)

SECURITY_TOOLS = (
    "openssl",
    "ssh",
    "sshd",
    "sudo",
    "age",
    "clamscan",
    "aide",
    "lynis",
)

VERSION = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,254}"
)


def validate_pacman_paths():
    check_system_path(DATABASE, directory=True)
    check_system_path(
        DATABASE + "/local", directory=True
    )
    check_system_path(
        DATABASE + "/local/ALPM_DB_VERSION",
        optional=True,
    )


def _run_pacman(
    operation, target, *,
    cancelled=lambda: False,
    timeout=30
):
    if operation not in ("-Q", "-Qkk", "-Qqo"):
        raise ValueError("Unsupported pacman operation.")

    if operation == "-Qqo":
        if not re.fullmatch(
            r"/(?:usr/)?(?:bin|sbin)/[A-Za-z0-9_.+-]+",
            target,
        ):
            raise ValueError("Invalid ownership query path.")

    elif not ARCH_PACKAGE.fullmatch(target):
        raise ValueError("Invalid Arch package name.")

    if cancelled():
        raise ScanCancelled()

    pacman = require_executable("pacman")
    env_tool = require_executable("env")

    validate_pacman_paths()

    with tempfile.TemporaryDirectory(
        prefix="zerotamper-pacman-",
        dir="/tmp",
    ) as temporary:

        home = Path(temporary)
        config = home / "pacman.conf"
        config.write_text("[options]\n")
        config.chmod(0o600)

        xdg = home / ".config"
        xdg.mkdir(mode=0o700)

        environment = safe_environment()

        environment.update({
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(xdg),
        })

        return run_bounded(
            [
                env_tool,
                "-i",
                *[
                    f"{key}={value}"
                    for key, value in environment.items()
                ],
                pacman,
                "--config", str(config),
                "--root", "/",
                "--dbpath", DATABASE,
                "--logfile", str(home / "pacman.log"),
                "--color", "never",
                operation,
                "--", target,
            ],
            cancelled=cancelled,
            timeout=timeout,
        )


def installed_version(package, *, cancelled=lambda: False):
    result = _run_pacman(
        "-Q", package,
        cancelled=cancelled,
        timeout=5,
    )

    if (
        result.incomplete
        or result.returncode != 0
        or result.stderr
        or not result.stdout.endswith(b"\n")
    ):
        raise ValueError("Installed package query failed.")

    text = result.stdout.decode("utf-8")

    match = re.fullmatch(
        re.escape(package) + r" ([^\n]+)\n",
        text,
    )

    if not match or not VERSION.fullmatch(match.group(1)):
        raise ValueError("Unexpected installed package identity.")

    return match.group(1)


def validate_package_metadata(package, version):
    if (
        not ARCH_PACKAGE.fullmatch(package)
        or not VERSION.fullmatch(version)
    ):
        raise ValueError("Invalid package metadata identity.")

    directory = Path(DATABASE) / "local" / (
        package + "-" + version
    )

    check_system_path(directory, directory=True)

    for name in ("desc", "files", "mtree"):
        filename = directory / name
        check_system_path(filename)

        if filename.stat().st_size == 0:
            raise ValueError("Empty package metadata: " + name)


def verify_pacman_package(
    package, *, cancelled=lambda: False, timeout=30
):
    if not isinstance(package, str) or not ARCH_PACKAGE.fullmatch(package):
        raise ValueError("Invalid Arch package name.")

    if cancelled():
        raise ScanCancelled()

    try:
        version = installed_version(
            package, cancelled=cancelled
        )

        validate_package_metadata(package, version)

        execution = _run_pacman(
            "-Qkk", package,
            cancelled=cancelled,
            timeout=timeout,
        )

        result = parse_pacman_verification(
            package,
            execution.returncode,
            execution.stdout,
            execution.stderr,
            incomplete=execution.incomplete,
        )

        if execution.reason:
            result["limitations"].append(execution.reason)

        result["installed_version"] = version

    except ScanCancelled:
        raise

    except (OSError, RuntimeError, ValueError) as exc:
        result = parse_pacman_verification(
            package, -1, b"", incomplete=True
        )

        result["limitations"].append(
            "Arch verification unavailable: "
            + ascii(str(exc))[:300]
        )

        return result

    # Do not equate total files with verified file digests.
    result["verification_scope"] = (
        "pacman detailed installed-file checks"
    )

    result["limitations"].append(
        "Actual digest verification coverage is unknown."
    )

    result["complete"] = False

    if result["status"] != "REVIEW":
        result["status"] = "NOT CHECKED"

    return result


def pacman_package_owners(executable, *, cancelled=lambda: False, audit=None):
    if cancelled():
        raise ScanCancelled()

    if audit is not None:
        return inspect_owners(executable, _owners_at, audit, cancelled)

    path = find_executable(executable)

    if path is None:
        return ()
    return _owners_at(path, cancelled=cancelled)


def _owners_at(path, *, cancelled):

    execution = _run_pacman(
        "-Qqo",
        os.fspath(path),
        cancelled=cancelled,
        timeout=5,
    )

    if (not execution.incomplete and execution.returncode == 1
            and not execution.stdout
            and execution.stderr == f"error: No package owns {path}\n".encode()):
        raise Unowned("No installed package owns the executable.")

    if (
        execution.incomplete
        or execution.returncode != 0
        or execution.stderr
        or not execution.stdout.endswith(b"\n")
    ):
        raise ValueError("Package ownership query failed.")

    owners = execution.stdout.decode("utf-8").split("\n")[:-1]

    if (
        not owners
        or len(owners) > 3
        or not all(
            ARCH_PACKAGE.fullmatch(name)
            for name in owners
        )
    ):
        raise ValueError("Invalid package ownership output.")

    return tuple(sorted(set(owners)))


def select_pacman_packages(*, cancelled=lambda: False):
    return select_packages(CORE_PACKAGES, SECURITY_TOOLS, pacman_package_owners, cancelled)
