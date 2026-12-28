"""Validate reference metadata from live AIDE checks."""

import re


def validate_aide_reference(reference):
    limits = {
        "configuration": 1024 * 1024,
        "database": 256 * 1024 * 1024
    }

    if type(reference) is not dict or set(reference) != set(limits):
        raise ValueError("Missing or invalid AIDE reference metadata.")

    validated = {}

    for name, limit in limits.items():
        item = reference[name]

        if type(item) is not dict or set(item) != {"sha256", "size"}:
            raise ValueError("Invalid AIDE reference metadata.")

        digest = item["sha256"]
        size = item["size"]

        if (
            not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or type(size) is not int
            or not 0 < size <= limit
        ):
            raise ValueError("Invalid AIDE reference fingerprint.")

        validated[name] = {
            "sha256": digest,
            "size": size
        }

    return validated


def attach_aide_reference(row, reference):
    validated = validate_aide_reference(reference)

    row["aide"]["reference"] = validated
    row["aide"]["reference_trust"] = "unverified"

    lines = [
        "",
        "REFERENCE FINGERPRINTS",
        "Configuration SHA-256: " + validated["configuration"]["sha256"],
        "Configuration size: " + str(validated["configuration"]["size"]) + " bytes",
        "Database SHA-256: " + validated["database"]["sha256"],
        "Database size: " + str(validated["database"]["size"]) + " bytes",
        "Reference measurements matched before and after the check.",
        "Reference authenticity is not independently verified."
    ]

    row["detail"] += "\n" + "\n".join(lines)

    return row


def validate_aide_baseline_record(record):
    """Validate AIDE metadata intended for a signed snapshot."""
    from datetime import datetime

    if (
        type(record) is not dict
        or set(record) != {"reference", "collected_at"}
    ):
        raise ValueError("Invalid AIDE baseline record.")

    reference = validate_aide_reference(record["reference"])
    stamp = record["collected_at"]

    if not isinstance(stamp, str) or len(stamp) > 64:
        raise ValueError("Invalid AIDE collection timestamp.")

    try:
        parsed = datetime.fromisoformat(stamp)

        if parsed.utcoffset() is None:
            raise ValueError("Timezone required.")

    except (ValueError, TypeError, OverflowError):
        raise ValueError(
            "Invalid AIDE collection timestamp."
        ) from None

    return {
        "reference": reference,
        "collected_at": stamp
    }


def compare_aide_baseline(reference, baseline, identity):
    """Compare against a baseline already authenticated by the caller."""
    current = validate_aide_reference(reference)

    if baseline is None or "aide_reference_v1" not in baseline:
        return "unverified", ()

    previous = validate_aide_baseline_record(
        baseline["aide_reference_v1"]
    )["reference"]

    if not identity or identity != baseline.get("identity"):
        return "device_mismatch", ()

    changed = tuple(
        name for name in ("configuration", "database")
        if current[name] != previous[name]
    )

    if changed:
        return "mismatch", changed

    return "match", ()


def record_live_aide_reference(
    snapshot, row, baseline=None, fingerprint=None
):
    """Process completed live AIDE evidence."""
    snapshot.pop("aide_reference_v1", None)

    aide = row.get("aide", {})

    if aide.get("source") != "live administrator-authorized run; unsigned":
        raise ValueError("Live AIDE evidence required.")

    record = validate_aide_baseline_record({
        "reference": aide.get("reference"),
        "collected_at": row.get("audit_completed_at")
    })

    state, changed = compare_aide_baseline(
        record["reference"],
        baseline if fingerprint else None,
        snapshot.get("identity")
    )

    aide["baseline_comparison"] = {
        "state": state,
        "changed": list(changed)
    }

    messages = {
        "unverified": (
            "No authenticated AIDE baseline reference available."
        ),
        "match": (
            "Reference matches the selected signature-verified baseline."
        ),
        "mismatch": (
            "Reference differs from signed baseline: "
            + ", ".join(changed)
        ),
        "device_mismatch": (
            "Device identity differs from the selected baseline."
        )
    }

    row["detail"] += (
        "\n\nSIGNED REFERENCE COMPARISON\n"
        + messages[state]
    )

    if state in ("mismatch", "device_mismatch"):
        row["status"] = "REVIEW"

    counts = aide.get("counts", {})

    eligible = (
        row.get("status") == "INFO"
        and isinstance(counts, dict)
        and set(counts) == {"added", "removed", "changed"}
        and all(
            type(value) is int and value == 0
            for value in counts.values()
        )
    )

    if eligible:
        snapshot["aide_reference_v1"] = record
        row["detail"] += (
            "\nReference metadata is eligible for explicit "
            "baseline signing approval."
        )
    else:
        row["detail"] += (
            "\nReference metadata excluded from new baseline "
            "because the audit requires review."
        )

    return row
