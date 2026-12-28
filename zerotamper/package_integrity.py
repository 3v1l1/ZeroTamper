"""Read-only installed package integrity evidence."""

import re

OUTPUT_LIMIT = 256 * 1024
EVIDENCE_LIMIT = 100

RPM_ATTRIBUTES = (
    "size",
    "mode",
    "digest",
    "device",
    "link",
    "owner",
    "group",
    "mtime",
    "capabilities",
)

RPM_FLAGS = re.compile(
    r"^([.S?][.M?][.5?][.D?][.L?]"
    r"[.U?][.G?][.T?][.P?])"
    r"[ \t]+(?:([cdglmr])[ \t]+)?(/.+)$"
)

RPM_MISSING = re.compile(
    r"^missing[ \t]+(?:([cdglmr])[ \t]+)?(/.+)$"
)

PACKAGE_NAME = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,254}"
)


def parse_rpm_verification(
    package, returncode, stdout, stderr=b"", *,
    incomplete=False
):
    """Parse bounded RPM output without inferring malware."""

    if not isinstance(package, str) or not PACKAGE_NAME.fullmatch(package):
        raise ValueError("Invalid package name.")

    if not isinstance(stdout, bytes) or not isinstance(stderr, bytes):
        raise TypeError("Expected raw command output.")

    records = []
    record_count = 0
    differences = 0
    missing = 0
    unavailable = 0
    unrecognized = 0
    limitations = []

    if incomplete:
        limitations.append("Execution did not complete normally.")

    if len(stdout) >= OUTPUT_LIMIT or len(stderr) >= OUTPUT_LIMIT:
        limitations.append("Command output limit reached.")

    if stderr:
        limitations.append(
            "RPM reported diagnostics: " + ascii(
                stderr[:2048].decode("utf-8", errors="replace")
            )
        )

    bounded = stdout[:OUTPUT_LIMIT]

    if bounded and not bounded.endswith(b"\n"):
        limitations.append("Output ended with an incomplete line.")

    for raw in bounded.split(b"\n")[:-1]:
        if not raw.strip():
            continue

        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError:
            unrecognized += 1
            continue

        match = RPM_FLAGS.fullmatch(line)
        absent = RPM_MISSING.fullmatch(line)

        if match:
            flags, marker, path = match.groups()
        elif absent:
            marker, path = absent.groups()
            flags = None
        else:
            unrecognized += 1
            continue

        if (
            len(path) > 4096
            or not path.isprintable()
        ):
            unrecognized += 1
            continue

        record = {
            "path": path,
            "file_type": marker or None,
            "changed": [],
            "unavailable": [],
            "missing": False,
        }

        if absent:
            # A diagnostic suffix can indicate failed access
            # rather than confirmed absence.
            if re.search(r" \([^)]*\)$", path):
                record["unavailable"].append("presence")
            else:
                record["missing"] = True
                missing += 1
        else:
            for flag, attribute in zip(flags, RPM_ATTRIBUTES):
                if flag == "?":
                    record["unavailable"].append(attribute)
                elif flag != ".":
                    record["changed"].append(attribute)

            if not record["changed"] and not record["unavailable"]:
                unrecognized += 1
                continue

        if record["changed"]:
            differences += 1

        if record["unavailable"]:
            unavailable += 1

        record_count += 1
        if len(records) < EVIDENCE_LIMIT:
            records.append(record)

    if unavailable:
        limitations.append("Some file attributes could not be verified.")

    if unrecognized:
        limitations.append(
            f"{unrecognized} unrecognized output lines."
        )

    if returncode not in (0, 1):
        limitations.append("Unexpected RPM exit status.")

    if returncode == 1 and not (
        differences or missing or unavailable
    ):
        limitations.append("RPM failed without recognized evidence.")

    if returncode == 0 and (
        differences or missing or unavailable
    ):
        limitations.append("RPM exit status conflicts with its output.")

    if differences or missing:
        status = "REVIEW"
    elif limitations:
        status = "NOT CHECKED"
    else:
        status = "NO FINDING"

    return {
        "package": package,
        "status": status,
        "complete": not limitations,
        "modified_files": differences,
        "missing_files": missing,
        "unverifiable_files": unavailable,
        "unrecognized_lines": unrecognized,
        "evidence": records,
        "evidence_truncated": record_count > len(records),
        "limitations": limitations,
        "returncode": returncode,
    }
