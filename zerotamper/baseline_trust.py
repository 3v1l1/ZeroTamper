"""Baseline freshness assessment, not cryptographic verification."""

from datetime import datetime, timezone, timedelta


BASELINE_MAX_AGE_DAYS = 90
BASELINE_CLOCK_TOLERANCE = 300


def baseline_timestamp(snapshot):
    """Return an aware UTC timestamp or None for invalid metadata."""
    if not isinstance(snapshot, dict):
        return None

    value = snapshot.get("created")

    if not isinstance(value, str) or len(value) > 64:
        return None

    try:
        stamp = datetime.fromisoformat(value)

        if stamp.utcoffset() is None:
            return None

        return stamp.astimezone(timezone.utc)

    except (ValueError, TypeError, OverflowError):
        return None


def freshness_warnings(snapshot, now=None):
    """Assess signed timestamp metadata using the local clock."""
    if now is None:
        now = datetime.now(timezone.utc)

    stamp = baseline_timestamp(snapshot)

    if stamp is None:
        return [
            "Baseline creation timestamp is invalid "
            "or has no timezone."
        ]

    age = now - stamp

    if age < -timedelta(seconds=BASELINE_CLOCK_TOLERANCE):
        return [
            "Baseline is future-dated. "
            "Check the system clock and reference origin."
        ]

    if age > timedelta(days=BASELINE_MAX_AGE_DAYS):
        return [
            f"Baseline is older than {BASELINE_MAX_AGE_DAYS} "
            "days. Review whether the reference remains relevant."
        ]

    return []


def replacement_warnings(current, candidate):
    """Keep chronology and evidence warnings independent."""
    if current is None:
        return []
    warnings = []
    previous = baseline_timestamp(current)
    proposed = baseline_timestamp(candidate)
    if previous is None or proposed is None:
        warnings.append("Baseline chronology cannot be verified.")
    elif proposed < previous:
        warnings.append("Possible rollback: the selected baseline is older than the active reference.")
    elif proposed == previous and current != candidate:
        warnings.append("Reference conflict: different snapshots have the same creation timestamp.")

    if current.get("identity") != candidate.get("identity"):
        warnings.append("Device identity differs from the active baseline. Verify the device independently.")

    old = current.get("files", {})
    new = candidate.get("files", {})
    if old != new:
        removed = len(old.keys() - new.keys())
        added = len(new.keys() - old.keys())
        changed = sum(old[p] != new[p] for p in old.keys() & new.keys())
        lost = sum(len(value) == 64 and len(new.get(path, "")) != 64
                   for path, value in old.items())
        warnings.append(
            f"File inventory differs. {removed} removed, {added} added, "
            f"{changed} changed. Previously recorded hashes lost: {lost}."
        )

    before = current.get("enabled_services")
    after = candidate.get("enabled_services")
    if before is None and after is not None:
        warnings.append("Enabled services are now inventoried. Previous service state is unknown.")
    elif before is not None and after is None:
        warnings.append("Enabled services inventory is no longer available.")
    elif before is not None and set(before) != set(after):
        warnings.append(
            f"Enabled services differ. {len(set(after) - set(before))} added, "
            f"{len(set(before) - set(after))} removed."
        )

    prior = current.get("protected_integrity_v1")
    proposed_inventory = candidate.get("protected_integrity_v1")
    if prior != proposed_inventory:
        if proposed_inventory is None:
            warnings.append("Protected inventory removed. Existing protected file checks will lose their reference.")
        elif prior is None:
            warnings.append("Protected inventory added. Verify its contents before trusting it.")
        else:
            warnings.append("Protected inventory differs. Review file metadata, hashes and directory coverage.")
    return warnings


def aide_replacement_warnings(current, candidate):
    """Warn before dropping or replacing signed AIDE protection."""
    if current is None:
        return []

    previous = current.get("aide_reference_v1")

    if previous is None:
        return []

    proposed = candidate.get("aide_reference_v1")

    if proposed is None:
        return [
            "AIDE reference downgrade: the proposed baseline "
            "does not contain the existing signed AIDE reference."
        ]

    from .aide_reference import validate_aide_baseline_record

    old = validate_aide_baseline_record(previous)
    new = validate_aide_baseline_record(proposed)

    if old["reference"] != new["reference"]:
        return [
            "Signed AIDE reference replacement: the configuration "
            "or database fingerprint differs from the active baseline. "
            "Verify the replacement independently."
        ]

    return []


def persistence_replacement_warnings(current, candidate):
    """Warn before replacing existing signed persistence evidence."""

    if current is None:
        return []

    previous = current.get("persistence_v2")

    if previous is None:
        return []

    proposed = candidate.get("persistence_v2")

    if proposed is None:
        return [
            "Persistence downgrade: the proposed baseline "
            "does not contain the existing persistence v2 inventory."
        ]

    from .persistence import validate_persistence_inventory

    validate_persistence_inventory(previous)
    validate_persistence_inventory(proposed)

    warnings = []

    if (
        previous["roots"] != proposed["roots"]
        or previous["files"] != proposed["files"]
    ):
        warnings.append(
            "Persistence monitoring scope changed. "
            "Review added or removed monitoring locations."
        )

    if previous["entries"] != proposed["entries"]:
        warnings.append(
            "Signed persistence evidence replacement: "
            "startup inventory entries differ from the active baseline. "
            "Investigate changes before accepting the replacement."
        )

    if previous["notes"] != proposed["notes"]:
        warnings.append(
            "Persistence coverage limitations changed. "
            "Review unavailable or incomplete evidence."
        )

    return warnings
