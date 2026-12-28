"""Conservative Linux package backend selection."""

import os
import re
import stat
from pathlib import Path

from .rpm_adapter import check_system_path
from .trusted_exec import check_permissions

MAX_RELEASE_SIZE = 64 * 1024

PROFILES = {
    "opensuse-tumbleweed": "rpm",
    "debian": "dpkg",
    "ubuntu": "dpkg",
    "linuxmint": "dpkg",
    "lmde": "dpkg",
    "kali": "dpkg",
    "zorin": "dpkg",
    "pop": "dpkg",
    "arch": "pacman",
    "manjaro": "pacman",
    "endeavouros": "pacman",
}

PENDING_RPM_PROFILES = {
    "fedora",
    "rhel",
    "rocky",
    "almalinux",
    "centos",
    "opensuse-leap",
    "opensuse",
    "sles",
    "sled",
}

VALID_ID = re.compile(r"[a-z0-9._-]{1,100}")


def parse_distribution_id(output):
    if not isinstance(output, bytes):
        raise TypeError("Expected raw distribution metadata.")

    if not output or len(output) > MAX_RELEASE_SIZE:
        raise ValueError("Invalid os-release size.")

    if b"\x00" in output:
        raise ValueError("Invalid os-release content.")

    identifiers = []

    for line in output.decode("utf-8").splitlines():
        if not line.startswith("ID="):
            continue

        value = line[3:].strip()

        if (
            len(value) >= 2
            and value[0] in ("'", '"')
            and value[-1] == value[0]
        ):
            value = value[1:-1]

        if not VALID_ID.fullmatch(value):
            raise ValueError("Invalid distribution identifier.")

        identifiers.append(value)

    if len(identifiers) != 1:
        raise ValueError("Missing or ambiguous distribution ID.")

    return identifiers[0]


def read_distribution_id():
    primary = Path("/etc/os-release")
    fallback = Path("/usr/lib/os-release")

    check_system_path("/etc", directory=True)

    try:
        info = primary.lstat()
    except FileNotFoundError:
        source = fallback
    else:
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid != 0:
                raise ValueError("Untrusted os-release symlink.")

            target = os.readlink(primary)

            if target not in (
                "../usr/lib/os-release",
                "/usr/lib/os-release",
            ):
                raise ValueError(
                    "Unexpected os-release symlink target."
                )

            source = fallback
        else:
            source = primary

    check_system_path(source)

    fd = os.open(
        source,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())

        check_permissions(info)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Invalid os-release file type.")

        data = stream.read(MAX_RELEASE_SIZE + 1)

    return parse_distribution_id(data)


def distribution_profile(distribution):
    if not isinstance(distribution, str) or not VALID_ID.fullmatch(distribution):
        raise ValueError("Invalid distribution identifier.")

    if distribution in PROFILES:
        return PROFILES[distribution], True

    if distribution in PENDING_RPM_PROFILES:
        return "rpm", False

    return "unsupported", False
