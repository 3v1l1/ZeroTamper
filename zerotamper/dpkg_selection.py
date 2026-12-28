"""Bounded Debian package selection."""

import os
import sys
import re

from .malware import ScanCancelled
from .package_scope import Unowned, inspect_owners, select_packages
from .dpkg_adapter import _run_dpkg
from .dpkg_integrity import DEB_PACKAGE
from .trusted_exec import find_executable, trusted_path


CORE_PACKAGES = (
    "dpkg",
    "libc6",
    "coreutils",
    "systemd",
    "libpam0g",
    "libpam-modules",
    "libssl3",
    "libssl3t64",
    "util-linux",
    "python3-minimal",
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
    "pkexec",
)

MAX_OWNERS = 3

def parse_owner_output(path, execution):
    """Parse exact ownership matches, rejecting diversions."""

    if execution.incomplete:
        raise ValueError("Ownership query incomplete.")

    expected_missing = (
        "dpkg-query: no path found matching pattern "
        + path + "\n"
    ).encode()

    if (
        execution.returncode == 1
        and not execution.stdout
        and execution.stderr == expected_missing
    ):
        return ()

    if execution.returncode != 0 or execution.stderr:
        raise ValueError("Ownership query failed.")

    if not execution.stdout.endswith(b"\n"):
        raise ValueError("Incomplete ownership output.")

    owners = set()

    for line in execution.stdout.decode("utf-8").split("\n")[:-1]:
        names, separator, reported_path = line.partition(": ")

        if not separator or reported_path != path:
            raise ValueError("Unexpected ownership record.")

        for name in names.split(", "):
            if not DEB_PACKAGE.fullmatch(name):
                raise ValueError("Invalid package owner.")

            owners.add(name)

            if len(owners) > MAX_OWNERS:
                raise ValueError("Package ownership limit exceeded.")

    if not owners:
        raise ValueError("Empty ownership output.")

    return tuple(sorted(owners))


def merged_usr_alias(path):
    if path.startswith("/usr/"):
        alternate = path[4:]
    else:
        alternate = "/usr" + path

    try:
        if os.path.samefile(path, alternate):
            return alternate
    except OSError:
        pass

    return None


def dpkg_package_owners(executable, *, cancelled=lambda: False, audit=None):
    if cancelled():
        raise ScanCancelled()

    if audit is not None:
        def lookup(path, *, cancelled):
            # Keep the literal owner even if the resolved executable is
            # supplied by a separate package (e.g. Ubuntu alternatives).
            candidates = [path]
            try:
                resolved = trusted_path(path)
            except (ValueError, OSError):
                pass
            else:
                if resolved != path:
                    candidates.append(resolved)
            found = set()
            for candidate in candidates:
                try:
                    found.update(_owners_at(candidate, cancelled=cancelled))
                except ScanCancelled:
                    raise
                except Unowned:
                    audit[0].append(f"{candidate}: no installed package owns this utility.")
                except (OSError, ValueError, RuntimeError) as exc:
                    audit[1].append(f"{ascii(candidate)}: ownership unavailable: " + ascii(str(exc))[:200])
            return tuple(sorted(found))

        return inspect_owners(executable, lookup, audit, cancelled)

    path = find_executable(executable)

    if path is None:
        return ()
    return _owners_at(path, cancelled=cancelled)


def _owners_at(path, *, cancelled):

    path = os.fspath(path)

    if (not path.startswith("/") or not path.isprintable()
            or len(os.fsencode(path)) > 4096
            or any(p in ("", ".", "..") for p in path[1:].split("/"))
            or any(c in path for c in "*?[]\\")):
        raise ValueError("Unsupported executable path.")

    candidates = [path]
    alternate = merged_usr_alias(path) if path.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")) else None

    if alternate:
        candidates.append(alternate)

    for candidate in candidates:
        if cancelled():
            raise ScanCancelled()

        execution = _run_dpkg(
            "dpkg-query",
            ["--search", "--", candidate],
            cancelled=cancelled,
            timeout=5,
        )

        owners = parse_owner_output(candidate, execution)

        if owners:
            return owners

    raise Unowned("No installed package owns the executable.")


def select_dpkg_packages(*, cancelled=lambda: False):
    return select_packages(CORE_PACKAGES, SECURITY_TOOLS, dpkg_package_owners, cancelled)
