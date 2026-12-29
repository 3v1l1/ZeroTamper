"""Package integrity findings for the application report."""

import os
import stat

from .malware import ScanCancelled
from .package_scan import scan_installed_packages

NAME = "Package integrity"
DETAIL_LIMIT = 20000

SCOPE = (
    "Selected installed packages only. Verification depends "
    "on the local package database, supported checks and "
    "accessible files. Metadata counts are not confirmed "
    "successful hashes. Changes can be legitimate. "
    "This is not a malware verdict or independent proof "
    "of package authenticity."
)


def _access_notes(report, cancelled):
    """Bound checks to retained RPM digest gaps. Never open or change files."""
    denied = checked = 0
    for result in report["results"]:
        for record in result.get("evidence", []):
            if checked >= 512:
                return denied
            if "digest" not in record.get("unavailable", ()):
                continue
            path = record.get("path")
            if not isinstance(path, str) or not path.startswith("/"):
                continue
            if cancelled():
                raise ScanCancelled()
            checked += 1
            try:
                if (stat.S_ISREG(os.lstat(path).st_mode)
                        and not os.access(path, os.R_OK, follow_symlinks=False)):
                    # A vanished file also returns False. Recheck before counting.
                    if stat.S_ISREG(os.lstat(path).st_mode):
                        denied += 1
            except PermissionError:
                denied += 1
            except (OSError, ValueError, NotImplementedError):
                continue
    return denied


def package_finding(report):
    """Convert structured package evidence into a finding."""

    eligible = report["digest_eligible_records"]

    if eligible is None:
        eligible = "Unknown"

    lines = [
        "Distribution: " + report["distribution"],
        "Verification engine: " + report["engine"],
        "",
        f'Packages selected: {len(report["selected_packages"])}',
        f'Packages attempted: {report["attempted_packages"]}',
        f'Packages without findings: {report["no_finding_packages"]}',
        f'Packages requiring review: {report["review_packages"]}',
        f'Incomplete packages: {report["incomplete_packages"]}',
        "",
        f'Digest-eligible records: {eligible}',
        f'Reported modified records: {report["modified_records"]}',
        f'Reported missing records: {report["missing_records"]}',
        f'Unverifiable records: {report["unverifiable_records"]}',
        "",
        *(["UTILITY FINDINGS", *report["tool_findings"], ""]
          if report.get("tool_findings") else []),
        *([f'Current user lacks read access for {report["unreadable_digest_records"]} '
           'unverified digest record(s).'] if report.get("unreadable_digest_records") else []),
        "PACKAGE RESULTS",
    ]

    ordered = sorted(
        report["results"],
        key=lambda item: (
            {"REVIEW": 0, "NOT CHECKED": 1}.get(
                item["status"], 2
            ),
            item["package"],
        ),
    )

    for result in ordered:
        lines.append(
            result["package"] + ": " + result["status"]
        )

        for note in result.get("limitations", []):
            lines.append("  " + str(note)[:500])

        records = sorted(
            result.get("evidence", []),
            key=lambda record: not bool(
                record.get("missing")
                or record.get("changed")
            ),
        )

        for record in records:
            attributes = []

            if record.get("missing"):
                attributes.append("missing")

            if record.get("changed"):
                attributes.append(
                    "changed: " + ", ".join(record["changed"])
                )

            if record.get("unavailable"):
                attributes.append(
                    "unavailable: "
                    + ", ".join(record["unavailable"])
                )

            lines.append(
                ("  Configuration difference: " if record.get("configuration_difference") else "  ")
                + ascii(record["path"])[:500]
                + " — " + "; ".join(attributes)
            )

        if result.get("evidence_truncated"):
            lines.append(
                "  Additional records exceeded the retained evidence limit."
            )

    if report["not_attempted"]:
        lines.extend([
            "",
            "Not attempted: "
            + ", ".join(report["not_attempted"]),
        ])

    if report["unavailable_tools"]:
        lines.extend([
            "",
            "Optional utilities absent from scope: "
            + ", ".join(report["unavailable_tools"]),
        ])

    if report["limitations"]:
        lines.extend([
            "",
            "SCAN LIMITATIONS",
            *report["limitations"],
        ])

    detail = "\n".join(lines)

    if len(detail) > DETAIL_LIMIT:
        detail = (
            detail[:DETAIL_LIMIT]
            + "\nAdditional summary text omitted."
        )

    return {
        "name": NAME,
        "status": report["status"],
        "detail": detail + "\n\n" + SCOPE,
        "package_integrity": report,
    }


def collect_package_finding(mode, cancelled=lambda: False):
    if cancelled():
        raise ScanCancelled()

    if mode != "Deep":
        return {
            "name": NAME,
            "status": "NOT CHECKED",
            "detail": (
                "Package integrity verification is included "
                "in Deep Scan only.\n\n" + SCOPE
            ),
        }

    try:
        report = scan_installed_packages(
            cancelled=cancelled
        )
        if report.get("engine") == "rpm" and report.get("unverifiable_records"):
            denied = _access_notes(report, cancelled)
            if denied:
                report = dict(report, unreadable_digest_records=denied)
        return package_finding(report)

    except ScanCancelled:
        raise

    except (OSError, RuntimeError, ValueError) as exc:
        return {
            "name": NAME,
            "status": "NOT CHECKED",
            "detail": (
                "Package verification unavailable: "
                + ascii(str(exc))[:500]
                + "\n\n" + SCOPE
            ),
        }
