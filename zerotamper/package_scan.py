"""Common reporting for installed package verification."""

import math
import time

from .malware import ScanCancelled

MAX_PACKAGES = 32


def collect_package_integrity(
    engine,
    select,
    verify,
    *,
    cancelled=lambda: False,
    budget=60,
):
    """Collect bounded, read-only package integrity evidence."""

    if (
        type(budget) not in (int, float)
        or not math.isfinite(budget)
        or not 0 < budget <= 120
    ):
        raise ValueError("Invalid package scan budget.")

    deadline = time.monotonic() + budget

    results = []
    limitations = []
    packages = []
    unavailable_tools = []
    ownership = {}
    tool_findings = []

    if cancelled():
        raise ScanCancelled()

    try:
        selection = select(cancelled=cancelled)

        tool_findings = selection.get("tool_findings", [])
        selected = selection["packages"]

        if (
            not isinstance(selected, list)
            or len(selected) > MAX_PACKAGES
            or not all(
                isinstance(name, str)
                and 0 < len(name) <= 255
                for name in selected
            )
        ):
            raise ValueError("Invalid package scope.")

        packages = sorted(set(selected))
        limitations.extend(selection["limitations"])
        unavailable_tools = selection["unavailable_tools"]
        ownership = selection["ownership"]

    except ScanCancelled:
        raise

    except (OSError, RuntimeError, ValueError) as exc:
        limitations.append(
            "Package selection unavailable: "
            + ascii(str(exc))[:300]
        )

    if not packages:
        limitations.append("No eligible packages selected.")

    for package in packages:
        if cancelled():
            raise ScanCancelled()

        if time.monotonic() >= deadline:
            limitations.append("Package scan time budget reached.")
            break

        try:
            result = verify(
                package,
                cancelled=cancelled,
            )

            if (
                result["package"] != package
                or result["status"] not in (
                    "REVIEW", "NOT CHECKED", "NO FINDING"
                )
            ):
                raise ValueError("Invalid verification result.")

        except ScanCancelled:
            raise

        except (OSError, RuntimeError, ValueError) as exc:
            result = {
                "package": package,
                "status": "NOT CHECKED",
                "complete": False,
                "modified_files": 0,
                "missing_files": 0,
                "unverifiable_files": 0,
                "evidence": [],
                "coverage": None,
                "limitations": [
                    "Verification failed: "
                    + ascii(str(exc))[:300]
                ],
            }

        results.append(result)

    if cancelled():
        raise ScanCancelled()

    reviewed = sum(
        r["status"] == "REVIEW" for r in results
    )

    unchecked = sum(
        r["status"] == "NOT CHECKED"
        or not r["complete"]
        for r in results
    )

    no_finding = sum(
        r["status"] == "NO FINDING"
        and r["complete"]
        for r in results
    )

    complete = (
        bool(packages)
        and len(results) == len(packages)
        and not limitations
        and not unchecked
    )

    if reviewed or tool_findings:
        status = "REVIEW"
    elif not complete:
        status = "NOT CHECKED"
    else:
        status = "NO FINDING"

    coverage = [
        r["coverage"]
        for r in results
        if r.get("coverage") is not None
    ]

    return {
        "schema": 1,
        "engine": engine,
        "status": status,
        "complete": complete,
        "selected_packages": packages,
        "attempted_packages": len(results),
        "review_packages": reviewed,
        "no_finding_packages": no_finding,
        "incomplete_packages": unchecked,
        "not_attempted": packages[len(results):],
        "modified_records": sum(
            r["modified_files"] for r in results
        ),
        "missing_records": sum(
            r["missing_files"] for r in results
        ),
        "unverifiable_records": sum(
            r["unverifiable_files"] for r in results
        ),
        "coverage_reported_packages": len(coverage),
        "digest_eligible_records": (
            sum(c["digest_eligible"] for c in coverage)
            if coverage else None
        ),
        "ownership": ownership,
        "tool_findings": tool_findings,
        "unavailable_tools": unavailable_tools,
        "limitations": limitations,
        "results": results,
    }


def scan_rpm_packages(*, cancelled=lambda: False, budget=60):
    from .rpm_adapter import select_rpm_packages
    from .rpm_coverage import verify_rpm_with_coverage

    return collect_package_integrity(
        "rpm",
        select_rpm_packages,
        verify_rpm_with_coverage,
        cancelled=cancelled,
        budget=budget,
    )


def scan_dpkg_packages(*, cancelled=lambda: False, budget=60):
    from .dpkg_selection import select_dpkg_packages
    from .dpkg_adapter import verify_dpkg_package, expand_architectures

    def select_instances(*, cancelled):
        return expand_architectures(select_dpkg_packages(cancelled=cancelled), cancelled=cancelled)

    return collect_package_integrity(
        "dpkg",
        select_instances,
        verify_dpkg_package,
        cancelled=cancelled,
        budget=budget,
    )


def scan_pacman_packages(*, cancelled=lambda: False, budget=60):
    from .pacman_adapter import (
        select_pacman_packages,
        verify_pacman_package,
    )

    return collect_package_integrity(
        "pacman",
        select_pacman_packages,
        verify_pacman_package,
        cancelled=cancelled,
        budget=budget,
    )


def scan_installed_packages(*, cancelled=lambda: False, budget=60):
    """Select the backend from trusted distribution metadata."""

    from .package_platform import (
        read_distribution_id,
        distribution_profile,
    )

    if cancelled():
        raise ScanCancelled()

    distribution = "unknown"
    engine = "unsupported"

    try:
        distribution = read_distribution_id()
        engine, enabled = distribution_profile(distribution)

        if not enabled:
            raise ValueError(
                "Distribution verification profile "
                "not available yet."
            )

    except (OSError, RuntimeError, ValueError) as exc:
        result = collect_package_integrity(
            engine,
            lambda **kwargs: {
                "packages": [],
                "ownership": {},
                "unavailable_tools": [],
                "limitations": [
                    ascii(str(exc))[:300]
                ],
            },
            lambda *args, **kwargs: None,
            cancelled=cancelled,
            budget=budget,
        )

    else:
        backends = {
            "rpm": scan_rpm_packages,
            "dpkg": scan_dpkg_packages,
            "pacman": scan_pacman_packages,
        }

        result = backends[engine](
            cancelled=cancelled,
            budget=budget,
        )

    result["distribution"] = distribution

    return result
