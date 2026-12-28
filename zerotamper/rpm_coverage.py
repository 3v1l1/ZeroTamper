"""RPM metadata coverage, separate from actual verification."""

import re
import stat

from .malware import ScanCancelled
from .package_integrity import PACKAGE_NAME, OUTPUT_LIMIT
from .rpm_adapter import _run_rpm, verify_rpm_package


QUERY = (
    "PACKAGE\t%{NAME}\n"
    "[FILE\t%{FILEMODES}\t%{FILEVERIFYFLAGS}"
    "\t%{FILEFLAGS}\t%{FILESTATES}"
    "\t%{FILEDIGESTS}\n]"
)

DIGEST_FLAG = 1
OPTIONAL_FLAGS = (1 << 3) | (1 << 6)


def parse_coverage(package, output):
    if not PACKAGE_NAME.fullmatch(package):
        raise ValueError("Invalid package name.")

    if (
        not output
        or len(output) >= OUTPUT_LIMIT
        or not output.endswith(b"\n")
    ):
        raise ValueError("Incomplete RPM metadata.")

    lines = output.decode("utf-8").split("\n")[:-1]

    counts = {
        "package_headers": 0,
        "file_records": 0,
        "regular_files": 0,
        "digest_eligible": 0,
        "excluded_regular": 0,
        "optional_regular": 0,
    }

    for line in lines:
        fields = line.split("\t")

        if fields == ["PACKAGE", package]:
            counts["package_headers"] += 1
            continue

        if (
            not counts["package_headers"]
            or len(fields) != 6
            or fields[0] != "FILE"
        ):
            raise ValueError("Unexpected RPM metadata record.")

        _, mode, verify, flags, state, digest = fields

        numbers = (mode, verify, flags, state)

        if not all(
            re.fullmatch(r"[0-9]{1,10}", value)
            for value in numbers
        ):
            raise ValueError("Invalid RPM metadata value.")

        mode, verify, flags, state = map(int, numbers)

        if mode > 65535 or max(verify, flags, state) > 0xffffffff:
            raise ValueError("RPM metadata value out of range.")

        counts["file_records"] += 1

        if not stat.S_ISREG(mode):
            continue

        counts["regular_files"] += 1

        if flags & OPTIONAL_FLAGS:
            counts["optional_regular"] += 1
            continue

        has_digest = (
            len(digest) in (32, 40, 56, 64, 96, 128)
            and re.fullmatch(r"[0-9a-fA-F]+", digest)
        )

        if state == 0 and verify & DIGEST_FLAG and has_digest:
            counts["digest_eligible"] += 1
        else:
            counts["excluded_regular"] += 1

    if not counts["package_headers"]:
        raise ValueError("Missing package header.")

    return counts


def rpm_package_coverage(package, *, cancelled=lambda: False):
    if not PACKAGE_NAME.fullmatch(package):
        raise ValueError("Invalid package name.")

    if cancelled():
        raise ScanCancelled()

    execution = _run_rpm(
        ["-q", "--qf", QUERY, "--", package],
        cancelled=cancelled,
        timeout=10,
    )

    if (
        execution.incomplete
        or execution.returncode != 0
        or execution.stderr
    ):
        raise ValueError("RPM coverage query incomplete.")

    return parse_coverage(package, execution.stdout)


def verify_rpm_with_coverage(
    package, *, cancelled=lambda: False, timeout=30
):
    """Combine reported verification findings with metadata scope."""

    result = verify_rpm_package(
        package,
        cancelled=cancelled,
        timeout=timeout,
    )

    result["coverage"] = None
    limitations = []

    try:
        coverage = rpm_package_coverage(
            package,
            cancelled=cancelled,
        )

        result["coverage"] = coverage

        if not coverage["digest_eligible"]:
            limitations.append(
                "No digest-eligible regular file records."
            )

        if coverage["excluded_regular"]:
            limitations.append(
                "Some regular file records lack digest coverage."
            )

    except ScanCancelled:
        raise

    except (OSError, RuntimeError, ValueError) as exc:
        limitations.append(
            "Coverage unavailable: " + ascii(str(exc))[:300]
        )

    if limitations:
        result["limitations"].extend(limitations)
        result["complete"] = False

        if result["status"] != "REVIEW":
            result["status"] = "NOT CHECKED"

    return result
