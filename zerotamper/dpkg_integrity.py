"""Debian package verification evidence and MD5 metadata."""

from fnmatch import fnmatchcase
import re

from .package_integrity import OUTPUT_LIMIT, EVIDENCE_LIMIT

DEB_PACKAGE = re.compile(
    r"[a-z0-9][a-z0-9+.-]{1,200}"
    r"(?::[a-z0-9][a-z0-9-]{0,30})?"
)

VERIFY_LINE = re.compile(
    r"^(\?[?M][?.5]\?{6})"
    r"[ \t]+(?:(c)[ \t]+)?(/.+)$"
)

MISSING_LINE = re.compile(
    r"^missing[ \t]+(?:(c)[ \t]+)?(/.+)$"
)


def parse_dpkg_verification(
    package, returncode, stdout, stderr=b"", *,
    incomplete=False, filters=()
):
    if not DEB_PACKAGE.fullmatch(package):
        raise ValueError("Invalid Debian package name.")

    if not isinstance(stdout, bytes) or not isinstance(stderr, bytes):
        raise TypeError("Expected raw command output.")

    records = []
    excluded = 0
    examples = []
    changed = missing = unavailable = unknown = count = 0
    limitations = []

    if incomplete:
        limitations.append("Execution incomplete.")

    if max(len(stdout), len(stderr)) >= OUTPUT_LIMIT:
        limitations.append("Output limit reached.")

    if stderr:
        limitations.append(
            "dpkg diagnostics: " + ascii(
                stderr[:2048].decode("utf-8", errors="replace")
            )
        )

    bounded = stdout[:OUTPUT_LIMIT]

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

        match = VERIFY_LINE.fullmatch(line)
        absent = MISSING_LINE.fullmatch(line)

        if match:
            flags, marker, path = match.groups()
        elif absent:
            marker, path = absent.groups()
        else:
            unknown += 1
            continue

        if not path.isprintable() or len(path) > 4096:
            unknown += 1
            continue

        record = {
            "path": path,
            "file_type": marker or None,
            "changed": [],
            "unavailable": [],
            "missing": False,
        }

        if absent:
            suffix = re.search(r" \(([^()]*)\)$", path)

            if suffix:
                if suffix.group(1) == "No such file or directory":
                    record["path"] = path[:suffix.start()]
                    record["missing"] = True
                else:
                    record["unavailable"].append("presence")
            else:
                record["missing"] = True

        else:
            # Unsupported positions are not permission failures.
            if flags[1] == "M":
                record["changed"].append("file_type")

            if flags[2] == "5":
                record["changed"].append("digest")

            elif flags[2] == "?":
                record["unavailable"].append("digest")

        if not (
            record["changed"]
            or record["unavailable"]
            or record["missing"]
        ):
            unknown += 1
            continue

        if record["missing"] and filters:
            actual = record["path"]
            if (actual.isascii() and all(part not in ("", ".", "..")
                                         for part in actual[1:].split("/"))):
                skip = next((exclude for exclude, pattern in reversed(filters)
                             if fnmatchcase(actual, pattern)), False)
                if skip:
                    excluded += 1
                    if len(examples) < 5:
                        examples.append(actual)
                    continue

        changed += bool(record["changed"])
        unavailable += bool(record["unavailable"])
        missing += record["missing"]
        count += 1

        if len(records) < EVIDENCE_LIMIT:
            records.append(record)

    if excluded:
        limitations.append(
            f"Absent paths matching current dpkg exclusions: {excluded}. "
            "Installation history unknown. Examples: " + ", ".join(ascii(p)[:100] for p in examples))
    if unavailable:
        limitations.append("Some checks could not be completed.")

    if unknown:
        limitations.append(f"{unknown} unrecognized output lines.")

    if returncode != 0:
        limitations.append("dpkg returned a nonzero exit status.")

    status = "REVIEW" if changed or missing else "NOT CHECKED"
    prefix = "No content differences reported. " if not limitations and not (changed or missing) else ""
    limitations.append(
        prefix + "Permissions, ownership and capabilities were not checked by dpkg."
    )

    return {
        "package": package,
        "status": status,
        "complete": not limitations,
        "modified_files": changed,
        "missing_files": missing,
        "excluded_files": excluded,
        "excluded_examples": examples,
        "unverifiable_files": unavailable,
        "unrecognized_lines": unknown,
        "evidence": records,
        "evidence_truncated": count > len(records),
        "limitations": limitations,
        "returncode": returncode,
    }


def _md5_paths(output):
    """Count recorded package MD5 entries, not successful hashes."""

    if not isinstance(output, bytes):
        raise TypeError("Expected raw metadata.")

    if len(output) >= OUTPUT_LIMIT:
        raise ValueError("MD5 metadata output limit reached.")

    if output and not output.endswith(b"\n"):
        raise ValueError("Incomplete MD5 metadata.")

    paths = set()

    for raw in output.split(b"\n")[:-1]:
        line = raw.decode("utf-8")

        match = re.fullmatch(
            r"[a-fA-F0-9]{32}  (.+)", line
        )

        if not match:
            raise ValueError("Invalid MD5 metadata record.")

        path = match.group(1)

        if (
            not path.isprintable()
            or len(path) > 4096
            or any(
                part in ("", ".", "..")
                for part in path.split("/")
            )
            or path in paths
        ):
            raise ValueError("Invalid or duplicate metadata path.")

        paths.add(path)

    return paths


def parse_md5_coverage(output):
    return {
        "digest_eligible": len(_md5_paths(output)),
        "digest_algorithm": "MD5",
        "scope": "recorded package md5sums",
    }
