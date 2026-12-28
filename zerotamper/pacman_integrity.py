"""Arch package integrity evidence."""

import re

from .package_integrity import OUTPUT_LIMIT, EVIDENCE_LIMIT

ARCH_PACKAGE = re.compile(
    r"[a-zA-Z0-9_][a-zA-Z0-9_+.-]{0,254}"
)

ATTRIBUTES = {
    "Permissions mismatch": "mode",
    "File type mismatch": "file_type",
    "UID mismatch": "owner",
    "GID mismatch": "group",
    "Modification time mismatch": "mtime",
    "Size mismatch": "size",
    "Symlink path mismatch": "link",
    "MD5 checksum mismatch": "md5",
    "SHA256 checksum mismatch": "sha256",
}

UNAVAILABLE = {
    "Permission denied": "presence",
    "failed to calculate MD5 checksum": "md5",
    "failed to calculate SHA256 checksum": "sha256",
    "MD5 checksum not available": "md5",
    "SHA256 checksum not available": "sha256",
}


def parse_pacman_verification(
    package, returncode, stdout, stderr=b"", *,
    incomplete=False
):
    if not isinstance(package, str) or not ARCH_PACKAGE.fullmatch(package):
        raise ValueError("Invalid Arch package name.")

    if not isinstance(stdout, bytes) or not isinstance(stderr, bytes):
        raise TypeError("Expected raw command output.")

    limitations = []
    records = {}
    warning_paths = set()
    unknown = 0
    summary = None

    if incomplete:
        limitations.append("Execution incomplete.")

    summary_pattern = re.compile(
        re.escape(package)
        + r": ([0-9]{1,9}) total files?, "
        + r"([0-9]{1,9}) altered files?"
    )

    evidence_pattern = re.compile(
        r"(warning|backup file): "
        + re.escape(package)
        + r": (/.+) \(([^()]*)\)"
    )

    for stream in (stdout, stderr):
        if len(stream) >= OUTPUT_LIMIT:
            limitations.append("Command output limit reached.")

        bounded = stream[:OUTPUT_LIMIT]

        if bounded and not bounded.endswith(b"\n"):
            limitations.append("Incomplete output line.")

        for raw in bounded.split(b"\n")[:-1]:
            if not raw.strip():
                continue

            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                unknown += 1
                continue

            match = summary_pattern.fullmatch(line)

            if match:
                if summary is not None:
                    unknown += 1
                    continue

                summary = tuple(map(int, match.groups()))
                continue

            match = evidence_pattern.fullmatch(line)

            if not match:
                unknown += 1
                continue

            marker, path, reason = match.groups()

            if len(path) > 4096 or not path.isprintable():
                unknown += 1
                continue

            if (
                reason not in ATTRIBUTES
                and reason not in UNAVAILABLE
                and reason != "No such file or directory"
            ):
                unknown += 1
                continue

            record = records.setdefault(path, {
                "path": path,
                "file_type": None,
                "changed": [],
                "unavailable": [],
                "missing": False,
            })

            if marker == "backup file":
                record["file_type"] = "backup"
            else:
                warning_paths.add(path)

            if reason in ATTRIBUTES:
                attribute = ATTRIBUTES[reason]

                if attribute not in record["changed"]:
                    record["changed"].append(attribute)

            elif reason in UNAVAILABLE:
                attribute = UNAVAILABLE[reason]

                if attribute not in record["unavailable"]:
                    record["unavailable"].append(attribute)

            else:
                record["missing"] = True

    # Only pacman's explicit backup marker qualifies. A warning for
    # the same path, a missing file or a permission change takes priority.
    configurations = set()
    for path, record in records.items():
        if (record["file_type"] == "backup" and path not in warning_paths
                and not record["missing"] and record["changed"]
                and set(record["changed"]) <= {"size", "mtime", "md5", "sha256"}):
            configurations.add(path)
            record["configuration_difference"] = True
    modified = sum(bool(r["changed"]) and path not in configurations
                   for path, r in records.items())
    missing = sum(r["missing"] for r in records.values())
    unavailable = sum(
        bool(r["unavailable"]) for r in records.values()
    )

    if unknown:
        limitations.append(
            f"{unknown} unrecognized output lines."
        )

    if unavailable:
        limitations.append("Some attributes could not be verified.")

    if summary is None:
        limitations.append("Package verification summary unavailable.")

    else:
        total, altered = summary

        if not total or altered > total:
            limitations.append("Invalid or empty verification scope.")

        if altered > len(records) - len(configurations):
            limitations.append(
                "Some reported alterations lack recognized evidence."
            )

        if returncode == 0 and altered:
            limitations.append(
                "Exit status conflicts with reported alterations."
            )

        if returncode == 1 and not altered:
            limitations.append(
                "Nonzero exit without reported altered files."
            )

    if returncode not in (0, 1):
        limitations.append("Unexpected pacman exit status.")

    if modified or missing or (configurations and (limitations or not summary or summary[1])):
        status = "REVIEW"
    elif limitations or configurations:
        status = "NOT CHECKED"
    else:
        status = "NO FINDING"

    if configurations:
        limitations.append(
            f"Configuration differences in {len(configurations)} package backup file(s). "
            "Confirm that the edits were intentional."
        )
    # Keep program differences ahead of configuration notes at the evidence cap.
    ordered = sorted(records.values(), key=lambda r: r["path"] in configurations)
    return {
        "configuration_files": len(configurations),
        "package": package,
        "status": status,
        "complete": not limitations,
        "modified_files": modified,
        "missing_files": missing,
        "unverifiable_files": unavailable,
        "unrecognized_lines": unknown,
        "evidence": ordered[:EVIDENCE_LIMIT],
        "evidence_truncated": len(records) > EVIDENCE_LIMIT,
        "limitations": limitations,
        "returncode": returncode,
        "coverage": None,
        "reported_total_files": (
            summary[0] if summary else None
        ),
        "reported_altered_files": (
            summary[1] if summary else None
        ),
    }
