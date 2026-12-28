"""Read-only ownership discovery, separate from execution authorization."""
import os
import re

from .malware import ScanCancelled
from .trusted_exec import SYSTEM_DIRS, trusted_path


class Unowned(ValueError):
    """A definitive negative ownership reply, not a failed query."""


def inspect_owners(name, query, audit, cancelled):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", name):
        raise ValueError("Invalid utility name.")
    alerts, limits = audit
    seen = set()
    owners = set()
    for directory in SYSTEM_DIRS:
        if cancelled():
            raise ScanCancelled()
        path = os.path.join(directory, name)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            limits.append(f"{path}: could not inspect utility path.")
            continue

        # Validate every spelling, even when /bin is an alias of /usr/bin.
        # Pass only the fixed, literal path to the package manager.
        try:
            trusted_path(path)
        except (OSError, ValueError):
            alerts.append(f"{path}: present but untrusted. Check ownership, permissions and links.")
        try:
            parent = os.stat(directory)
            key = (parent.st_dev, parent.st_ino, info.st_dev, info.st_ino)
        except OSError:
            key = path
        if key in seen:
            continue
        seen.add(key)
        try:
            owners.update(query(path, cancelled=cancelled))
        except ScanCancelled:
            raise
        except Unowned:
            alerts.append(f"{path}: no installed package owns this utility.")
        except (OSError, RuntimeError, ValueError) as exc:
            limits.append(f"{path}: ownership unavailable: " + ascii(str(exc))[:240])
    return tuple(sorted(owners))


def select_packages(core, tools, lookup, cancelled):
    packages = set(core)
    ownership, absent, limits, alerts = {}, [], [], []
    for name in tools:
        if cancelled():
            raise ScanCancelled()
        before = len(limits), len(alerts)
        try:
            owners = lookup(name, cancelled=cancelled, audit=(alerts, limits))
        except ScanCancelled:
            raise
        except (OSError, RuntimeError, ValueError) as exc:
            limits.append(f"{name}: " + ascii(str(exc))[:300])
            continue
        if owners:
            ownership[name] = list(owners)
            packages.update(owners)
        elif before == (len(limits), len(alerts)):
            absent.append(name)
    from .package_scan import MAX_PACKAGES
    if len(packages) > MAX_PACKAGES:
        ordered = list(dict.fromkeys(core)) + sorted(packages.difference(core))
        limits.append(f"Package limit reached. {len(packages)-MAX_PACKAGES} additional packages not checked.")
        packages = set(ordered[:MAX_PACKAGES])
    return {
        "packages": sorted(packages),
        "ownership": ownership,
        "unavailable_tools": absent,
        "tool_findings": alerts,
        "limitations": limits,
    }
