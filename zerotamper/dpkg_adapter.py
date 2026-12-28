"""Unprivileged Debian package integrity verification."""

import os
import re
import stat
import time
import tempfile
from pathlib import Path

from .malware import ScanCancelled
from .package_exec import run_bounded
from .dpkg_integrity import (
    DEB_PACKAGE,
    parse_dpkg_verification,
    _md5_paths,
    OUTPUT_LIMIT,
)
from .rpm_adapter import check_system_path
from .trusted_exec import (
    require_executable,
    safe_environment,
)

DATABASE = "/var/lib/dpkg"

STATUS_FORMAT = (
    "${binary:Package}\t${Architecture}\t"
    "${db:Status-Status}\t${db:Status-Eflag}\n"
)


def validate_dpkg_paths():
    check_system_path(DATABASE, directory=True)
    check_system_path(DATABASE + "/status")
    check_system_path(
        DATABASE + "/info", directory=True
    )

    for name in (
        "diversions",
        "statoverride",
        "arch",
    ):
        check_system_path(
            DATABASE + "/" + name,
            optional=True,
        )

    check_system_path(
        "/etc/dpkg/dpkg.cfg",
        optional=True,
    )

    directory = "/etc/dpkg/dpkg.cfg.d"

    if check_system_path(
        directory, optional=True, directory=True
    ):
        with os.scandir(directory) as entries:
            for index, entry in enumerate(entries):
                if index >= 256:
                    raise ValueError(
                        "dpkg configuration limit exceeded."
                    )

                if re.match(
                    r"^[A-Za-z0-9_-]", entry.name
                ):
                    check_system_path(entry.path)


def _run_dpkg(
    tool, args, *,
    cancelled=lambda: False,
    timeout=30
):
    if tool not in ("dpkg", "dpkg-query"):
        raise ValueError("Invalid Debian executable.")

    if cancelled():
        raise ScanCancelled()

    executable = require_executable(tool)
    env_tool = require_executable("env")

    validate_dpkg_paths()

    with tempfile.TemporaryDirectory(
        prefix="zerotamper-dpkg-",
        dir="/tmp",
    ) as temporary:

        home = Path(temporary)
        config = home / ".config"
        config.mkdir(mode=0o700)

        environment = safe_environment()

        environment.update({
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(config),
            "DPKG_COLORS": "never",
        })

        command = [
            env_tool,
            "-i",
            *[
                f"{key}={value}"
                for key, value in environment.items()
            ],
            executable,
        ]

        if tool == "dpkg":
            command.append("--root=/")

        command.append("--admindir=" + DATABASE)

        if tool == "dpkg-query":
            command.append("--no-pager")

        return run_bounded(
            command + list(args),
            cancelled=cancelled,
            timeout=timeout,
        )


def expand_architectures(selection, *, cancelled=lambda: False):
    """Resolve all installed instances in one bounded read-only query."""
    if cancelled():
        raise ScanCancelled()
    requested = selection["packages"]
    if not requested or len(requested) > 32:
        return selection
    if not all(DEB_PACKAGE.fullmatch(name) for name in requested):
        raise ValueError("Invalid Debian selection.")
    bases = sorted({name.split(":")[0] for name in requested})
    try:
        result = _run_dpkg(
            "dpkg-query", ["--show", "--showformat=" + STATUS_FORMAT, "--", *bases],
            cancelled=cancelled, timeout=5)
        if (result.incomplete or result.returncode not in (0, 1)
                or len(result.stdout) >= OUTPUT_LIMIT or not result.stdout.endswith(b"\n")):
            raise ValueError("Incomplete architecture query.")
        instances = {base: set() for base in bases}
        for line in result.stdout.decode("utf-8").split("\n")[:-1]:
            name, arch, status, error = line.split("\t")
            base, _, qualifier = name.partition(":")
            # dpkg-query may list a dependency-only name with no architecture.
            # Leave absent packages in scope unless an installed alternative exists.
            if (name in instances and not arch and status == "not-installed"
                    and error in ("", "ok")):
                continue
            if (base not in instances or not DEB_PACKAGE.fullmatch(name)
                    or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", arch)
                    or (qualifier and arch != qualifier)):
                raise ValueError("Invalid architecture response.")
            if status == "installed" and error == "ok":
                instances[base].add(arch)
            elif status != "config-files":
                selection["limitations"].append(f"{name}: incomplete installation.")
        # Debian's time64 transition renamed the OpenSSL 3 runtime.
        # Ignore only the exact missing-alternative diagnostic when the
        # other runtime is installed. Keep every other diagnostic visible.
        alternatives = {"libssl3", "libssl3t64"}
        omit = set()
        if alternatives.issubset(requested):
            installed = {n for n in alternatives if instances[n]}
            if installed:
                omit = alternatives - installed
            else:
                selection["limitations"].append("No installed OpenSSL 3 runtime identified.")
        expected = b"".join(
            f"dpkg-query: no packages found matching {name}\n".encode()
            for name in sorted(omit))
        if (result.stderr or result.returncode) and not (
                expected and result.returncode == 1 and result.stderr == expected):
            selection["limitations"].append("Architecture query reported diagnostics.")
        expanded = set()
        for name in requested:
            if name in omit:
                continue
            base = name.split(":")[0]
            arches = instances[base]
            if len(arches) > 1:
                expanded.update(base + ":" + arch for arch in arches)
                if ":" in name and name.split(":")[1] not in arches:
                    expanded.add(name)
            else:
                expanded.add(name)
        if len(expanded) > 32:
            selection["limitations"].append("Architecture expansion exceeds package limit.")
        else:
            selection["packages"] = sorted(expanded)
    except ScanCancelled:
        raise
    except (ValueError, OSError, RuntimeError):
        selection["limitations"].append("Architecture discovery incomplete. Checking original selection.")
    return selection


def path_filters():
    """Load bounded, root-controlled dpkg filter rules, in application order."""
    directory = "/etc/dpkg/dpkg.cfg.d"
    files = []
    if check_system_path(directory, directory=True, optional=True):
        with os.scandir(directory) as entries:
            for index, entry in enumerate(entries):
                if index >= 256:
                    raise ValueError("Too many dpkg configuration files.")
                if re.match(r"^[a-zA-Z0-9_-]", entry.name):
                    files.append(entry.path)
    files.sort(key=os.fsencode)
    main = "/etc/dpkg/dpkg.cfg"
    if check_system_path(main, optional=True):
        files.append(main)
    rules = []
    remaining = OUTPUT_LIMIT
    for path in files:
        check_system_path(path)
        with open(path, "rb") as stream:
            raw = stream.read(remaining + 1)
        remaining -= len(raw)
        if remaining < 0:
            raise ValueError("Oversized dpkg configuration.")
        for line in raw.decode("utf-8").splitlines():
            line = line.strip()
            if not line.startswith(("path-exclude", "path-include")):
                continue
            match = re.fullmatch(r"path-(exclude|include)(?:\s*=\s*|\s+)(/\S+)", line)
            if (not match or len(rules) >= 128 or len(match[2]) > 512
                    or any(c in match[2] for c in "\\[]\"'")):
                raise ValueError("Unsupported dpkg filter syntax.")
            rules.append((match[1] == "exclude", match[2]))
    return tuple(rules)


def installed_package(package, *, cancelled=lambda: False):
    """Require a single fully installed package instance."""

    if not DEB_PACKAGE.fullmatch(package):
        raise ValueError("Invalid Debian package name.")

    result = _run_dpkg(
        "dpkg-query",
        [
            "--show",
            "--showformat=" + STATUS_FORMAT,
            "--", package,
        ],
        cancelled=cancelled,
        timeout=5,
    )

    if (
        result.incomplete
        or result.returncode != 0
        or result.stderr
    ):
        raise ValueError("Installed package query failed.")

    if not result.stdout.endswith(b"\n"):
        raise ValueError("Incomplete installed package status.")

    lines = result.stdout.decode("utf-8").splitlines()

    if len(lines) != 1:
        raise ValueError("Ambiguous installed package.")

    fields = lines[0].split("\t")

    if len(fields) != 4:
        raise ValueError("Invalid package status fields.")

    name, architecture, status, error = fields

    if (
        not DEB_PACKAGE.fullmatch(name)
        or not re.fullmatch(
            r"[a-z0-9][a-z0-9-]{0,30}", architecture
        )
        or name.split(":")[0] != package.split(":")[0]
        or (
            ":" in package
            and package.split(":")[1] != architecture
        )
        or (
            ":" in name
            and name.split(":")[1] != architecture
        )
        or status != "installed"
        or error != "ok"
    ):
        raise ValueError("Package not fully installed.")

    return name, architecture


def validate_package_metadata(name, architecture):
    """Validate expected package list and checksum paths."""

    base = name.split(":")[0]

    candidates = {
        base,
        name,
        base + ":" + architecture,
    }

    found_list = False
    found_md5 = False

    for candidate in sorted(candidates):
        prefix = DATABASE + "/info/" + candidate

        if check_system_path(
            prefix + ".list", optional=True
        ):
            found_list = True

        if check_system_path(
            prefix + ".md5sums", optional=True
        ):
            found_md5 = True

    if not found_list:
        raise ValueError("Package file inventory unavailable.")

    return found_md5


def _inventory_coverage(listing, configs, digests, *, cancelled=lambda: False):
    """Count observed regular files outside dpkg's separate conffile scope."""
    deadline = time.monotonic() + 5

    def lines(raw):
        if len(raw) >= OUTPUT_LIMIT or (raw and not raw.endswith(b"\n")):
            raise ValueError("Truncated package inventory.")
        for item in raw.split(b"\n")[:-1]:
            if cancelled():
                raise ScanCancelled()
            if time.monotonic() >= deadline:
                raise ValueError("Package inventory time limit reached.")
            yield item.decode("utf-8")

    def validated(path):
        if (not path.startswith("/") or len(path) > 4096 or not path.isprintable()
                or any(x in ("", ".", "..") for x in path[1:].split("/"))):
            raise ValueError("Invalid package inventory path.")
        return path

    excluded = set()
    for line in lines(configs):
        if not line:
            continue
        match = re.fullmatch(r" (/.*) [a-fA-F0-9]{32}(?: (?:obsolete|remove-on-upgrade))?", line)
        if not match:
            raise ValueError("Unrecognized conffile metadata.")
        excluded.add(validated(match[1]))

    seen = set()
    regular = missing = unknown = 0
    if not listing:
        raise ValueError("Empty package file list.")
    for path in lines(listing):
        if path in ("/.", "/"):
            continue
        validated(path)
        if path in seen:
            raise ValueError("Duplicate package path.")
        seen.add(path)
        if path in excluded:
            continue
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            unknown += 1
            continue
        if stat.S_ISREG(mode):
            regular += 1
            missing += path[1:] not in digests

    return {"listed_regular_files": regular, "missing_checksums": missing,
            "unclassified_paths": unknown}


def verify_dpkg_package(
    package, *, cancelled=lambda: False, timeout=30
):
    if not isinstance(package, str) or not DEB_PACKAGE.fullmatch(package):
        raise ValueError("Invalid Debian package name.")

    if cancelled():
        raise ScanCancelled()

    try:
        name, architecture = installed_package(
            package, cancelled=cancelled
        )

        has_md5 = validate_package_metadata(
            name, architecture
        )

        execution = _run_dpkg(
            "dpkg",
            [
                "--verify-format=rpm",
                "--verify",
                "--", name,
            ],
            cancelled=cancelled,
            timeout=timeout,
        )

        rules = ()
        filter_error = False
        if b"missing" in execution.stdout:
            try:
                rules = path_filters()
            except (ValueError, RuntimeError, OSError):
                filter_error = True
        result = parse_dpkg_verification(
            package,
            execution.returncode,
            execution.stdout,
            execution.stderr,
            incomplete=execution.incomplete, filters=rules,
        )

        if filter_error:
            result["limitations"].append("Could not confirm dpkg path exclusions. Missing entries retained.")
        if execution.reason:
            result["limitations"].append(execution.reason)

    except ScanCancelled:
        raise

    except (OSError, RuntimeError, ValueError) as exc:
        result = parse_dpkg_verification(
            package, -1, b"", incomplete=True
        )

        result["coverage"] = None

        result["limitations"].append(
            "Debian verification unavailable: "
            + ascii(str(exc))[:300]
        )

        return result

    result["coverage"] = None
    limitations = []

    def query(args):
        answer = _run_dpkg("dpkg-query", args, cancelled=cancelled, timeout=10)
        if (answer.incomplete or answer.returncode != 0 or answer.stderr
                or len(answer.stdout) >= OUTPUT_LIMIT):
            raise ValueError("Package metadata query failed.")
        return answer.stdout

    try:
        digests = (_md5_paths(query(["--control-show", name, "md5sums"]))
                   if has_md5 else set())
        if not digests:
            limitations.append("No recorded package MD5 file digests.")
        listing = query(["--listfiles", "--", name])
        configs = query(["--show", "--showformat=${Conffiles}\\n", "--", name])
        counts = _inventory_coverage(listing, configs, digests, cancelled=cancelled)
        result["coverage"] = {
            "digest_algorithm": "MD5", "digest_eligible": len(digests),
            "scope": "recorded package md5sums", **counts,
        }
        limitations.append(
            f'Listed regular files without a checksum (excluding conffiles): '
            f'{counts["missing_checksums"]} of {counts["listed_regular_files"]}.'
        )
        if counts["unclassified_paths"]:
            limitations.append(
                f'Could not classify {counts["unclassified_paths"]} package paths.'
            )

    except ScanCancelled:
        raise

    except (OSError, RuntimeError, ValueError) as exc:
        limitations.append(
            "MD5 coverage unavailable: "
            + ascii(str(exc))[:300]
        )

    if limitations:
        result["limitations"].extend(limitations)
        result["complete"] = False

        if result["status"] != "REVIEW":
            result["status"] = "NOT CHECKED"

    return result
