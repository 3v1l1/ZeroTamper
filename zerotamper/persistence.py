"""Bounded, read-only startup persistence inventory."""

import hashlib
import os
import re
import stat
import time
from pathlib import Path

MAX_DEPTH = 8
MAX_ENTRIES = 4096
MAX_FILE = 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_NOTES = 128
MAX_GAP_BYTES = 256 * 1024
GAP_LIMIT = "Coverage index full. Additional limitations omitted."
OBSERVATION_FAILURE = "Path verification failed: "
# Match a whole repr-quoted path, including colons and escaped quotes.
NOTE_PATH = re.compile(r"""^('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"): """)
MAX_SECONDS = 30
CONTENT_ONLY = "Unreadable regular files: metadata only, contents unverified."


class RootLimit(Exception):
    """Local allowance exhausted. Continue with the next startup root."""

DIR_FLAGS = (
    os.O_RDONLY | os.O_DIRECTORY |
    os.O_NOFOLLOW | os.O_CLOEXEC
)

FILE_FLAGS = (
    os.O_RDONLY | os.O_NOFOLLOW |
    os.O_NONBLOCK | os.O_CLOEXEC
)


class PersistenceCancelled(Exception):
    pass


class InventoryLimit(Exception):
    pass


def file_identity(st):
    return (
        st.st_dev, st.st_ino, st.st_mode,
        st.st_uid, st.st_gid, st.st_size,
        st.st_mtime_ns, st.st_ctime_ns
    )


def metadata(st, kind):
    return {
        "type": kind,
        "mode": stat.S_IMODE(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid
    }


def open_directory(path):
    """Open each ancestor without following symbolic links."""
    fd = os.open("/", DIR_FLAGS)

    try:
        for part in path.parts[1:]:
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise



def default_persistence_roots(home=None):
    """Selected persistent startup directories; no environment overrides."""
    home = Path.home() if home is None else Path(home)

    if not home.is_absolute() or home == Path("/") or ".." in home.parts:
        raise ValueError("Invalid home directory.")

    system = (
        "/etc/systemd/system",
        "/etc/systemd/user",
        "/etc/systemd/system.control",
        "/etc/systemd/user.control",
        "/usr/local/lib/systemd/system",
        "/usr/local/lib/systemd/user",
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron",
        "/etc/xdg/autostart",
        "/etc/profile.d",
        "/etc/environment.d",
        "/etc/init.d",
        "/etc/X11/Xsession.d",
    )

    user = (
        ".config/autostart",
        ".config/systemd/user",
        ".config/systemd/user.control",
        ".local/share/systemd/user",
        ".config/environment.d",
        ".config/plasma-workspace/env",
    )

    return sorted(
        set(map(Path, system)) |
        {home / path for path in user}
    )


def default_persistence_files(home=None):
    home = Path.home() if home is None else Path(home)

    if not home.is_absolute() or home == Path("/") or ".." in home.parts:
        raise ValueError("Invalid home directory.")

    system = (
        "/etc/crontab",
        "/etc/anacrontab",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/bashrc",
        "/etc/environment",
        "/etc/ld.so.preload",
        "/etc/rc.local",
        "/etc/rc.d/rc.local",
        "/etc/zshenv",
        "/etc/zsh/zshenv",
        "/etc/zsh/zshrc",
    )

    user = (
        ".profile",
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
        ".xprofile",
        ".xinitrc",
        ".xsession",
        ".ssh/authorized_keys",
        ".ssh/rc",
        ".config/fish/config.fish",
    )

    return sorted(
        set(map(Path, system)) |
        {home / path for path in user}
    )


def _gap_id(path):
    """An index match can only reduce confidence in removal."""
    return hashlib.sha256(str(path).encode("utf-8", "surrogatepass")).hexdigest()[:40]


def baseline_snapshot(snapshot):
    """Prepare a new RC9-compatible reference before approval, never during verification."""
    if "persistence_v2" not in snapshot:
        return snapshot
    inv = snapshot["persistence_v2"]
    validate_persistence_inventory(inv)
    reference = dict(inv)
    # Only a live inventory needs these lookup tables. Preserve the actual
    # observations, earlier verification failures and incomplete coverage.
    reference.pop("overflow_gaps", None)
    reference.pop("overflow_gap_ids", None)
    if inv["notes"] and inv["notes"][-1] == GAP_LIMIT:
        reference["notes"] = inv["notes"][:-1] + ["Additional limitations omitted."]
    validate_persistence_inventory(reference)
    return dict(snapshot, persistence_v2=reference)


def collect_persistence(roots, cancelled=lambda: False, *, files=()):
    roots = sorted(set(map(Path, roots)))
    files = sorted(set(map(Path, files)))

    if any(
        not p.is_absolute() or p == Path("/")
        or ".." in p.parts or p.anchor != "/"
        for p in roots + files
    ):
        raise ValueError("Invalid persistence root.")

    entries = {}
    notes = []
    overflow_failures = set()
    overflow_gaps = set()
    compact = False
    gap_bytes = 0
    scoped = True
    visited = 0
    total_bytes = 0
    deadline = time.monotonic() + MAX_SECONDS

    entry_end, byte_end, time_end = MAX_ENTRIES, MAX_TOTAL, deadline

    def note(path, message):
        nonlocal gap_bytes, scoped, compact
        if len(notes) < MAX_NOTES:
            notes.append(f"{str(path)!r}: {message}")
        else:
            if len(notes) == MAX_NOTES:
                notes.append("Additional limitations omitted.")
            # Only publish a complete index. Global budgets or paths that
            # cannot be recorded require the conservative legacy fallback.
            value = str(path)
            if scoped and (not value.startswith('/') or len(value) > 4096):
                scoped = False
                if value.startswith('/'):
                    notes[-1] = GAP_LIMIT
            if scoped:
                key = _gap_id(value) if compact else value
                if key not in overflow_gaps:
                    gap_bytes += len(key.encode("utf-8", "surrogatepass"))
                    if gap_bytes > MAX_GAP_BYTES and not compact:
                        # Even 4352 identifiers fit below the original ceiling.
                        ids = {_gap_id(item) for item in overflow_gaps}
                        overflow_gaps.clear()
                        overflow_gaps.update(ids)
                        compact = True
                        key = _gap_id(value)
                        gap_bytes = 40 * (len(overflow_gaps) + 1)
                    if gap_bytes > MAX_GAP_BYTES or len(overflow_gaps) >= MAX_ENTRIES + 256:
                        scoped = False
                        notes[-1] = GAP_LIMIT
                    else:
                        overflow_gaps.add(key)
            # Bound diagnostics separately from direct observations. Resource
            # limits never become evidence of a lost path.
            if message.startswith(OBSERVATION_FAILURE) and len(str(path)) <= 4096:
                overflow_failures.add(str(path))

    def access_note(path, exc):
        # Resource limits say nothing about the path itself.
        reason = str(exc)
        if isinstance(exc, OSError):
            reason = OBSERVATION_FAILURE + reason
        note(path, reason)

    def check():
        if cancelled():
            raise PersistenceCancelled()
        now = time.monotonic()
        if now >= deadline:
            raise InventoryLimit("Inventory time limit reached.")
        if now >= time_end:
            raise RootLimit("Directory time limit reached.")

    def visit():
        nonlocal visited
        check()
        if visited >= MAX_ENTRIES:
            raise InventoryLimit("Inventory entry limit reached.")
        if visited >= entry_end:
            raise RootLimit("Directory entry limit reached.")
        visited += 1

    def observe_file(parent, name, expected, path):
        try:
            if expected.st_size > MAX_FILE:
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if file_identity(current) != file_identity(expected):
                    raise ValueError("File changed during observation.")
                note(path, "File exceeds 1 MiB limit; metadata only.")
                return dict(metadata(current, "unreadable"), size=current.st_size)
            return read_file(parent, name, expected)
        except OSError:
            # A failed read does not erase a stable directory observation.
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if file_identity(current) != file_identity(expected):
                raise ValueError("File changed during failed read.")
            if CONTENT_ONLY not in notes and len(notes) < MAX_NOTES:
                notes.append(CONTENT_ONLY)
            return metadata(current, "unreadable")

    def read_file(parent, name, expected, *, pinned=None):
        nonlocal total_bytes

        if expected.st_size > MAX_FILE:
            raise ValueError("File exceeds 1 MiB limit.")

        if expected.st_size + 1 > byte_end - total_bytes:
            raise ValueError("Total read limit reached.")

        if pinned is None:
            fd = os.open(name, FILE_FLAGS, dir_fd=parent)
        else:
            # Only reopen our own pre-checked O_PATH handle for data.
            fd = os.open(f"/proc/self/fd/{pinned}",
                         os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)

        try:
            before = os.fstat(fd)

            if (
                not stat.S_ISREG(before.st_mode)
                or file_identity(before) != file_identity(expected)
            ):
                raise ValueError("File changed before reading.")

            digest = hashlib.sha256()
            size = 0

            while True:
                check()
                chunk = os.read(fd, min(65536, before.st_size + 1 - size))

                if not chunk:
                    break

                size += len(chunk)
                total_bytes += len(chunk)

                if total_bytes > MAX_TOTAL:
                    raise InventoryLimit("Total read limit reached.")

                if size > before.st_size:
                    raise ValueError("File changed during reading.")

                digest.update(chunk)

            after = os.fstat(fd)
            current = os.stat(
                name, dir_fd=parent, follow_symlinks=pinned is not None
            )

            if (
                size != before.st_size
                or file_identity(before) != file_identity(after)
                or file_identity(before) != file_identity(current)
            ):
                raise ValueError("File changed during reading.")

            return {
                **metadata(before, "file"),
                "sha256": digest.hexdigest()
            }
        finally:
            os.close(fd)

    def observe_link(parent, name, path, st):
        entry = {**metadata(st, "link"), "target": os.readlink(name, dir_fd=parent)}
        check()
        # A conventional unit mask records the link itself. Never open a device.
        if entry["target"] == "/dev/null" and "systemd" in path.parts:
            after = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if file_identity(st) != file_identity(after):
                raise ValueError("Link changed during reading.")
            return entry
        try:
            # Let Linux bound chain resolution. O_PATH does not open a
            # FIFO or device for I/O. Never enumerate linked directories.
            pin = os.open(name, os.O_PATH | os.O_CLOEXEC, dir_fd=parent)
            try:
                expected = os.fstat(pin)
                if not stat.S_ISREG(expected.st_mode):
                    raise ValueError("Link target is not a regular file.")
                location = Path(os.readlink(f"/proc/self/fd/{pin}"))
                if (not location.is_absolute()
                        or location.parts[1:2] in (("proc",), ("sys",), ("dev",))):
                    raise ValueError("Virtual filesystem link target skipped.")
                entry["resolved"] = read_file(parent, name, expected, pinned=pin)
            finally:
                os.close(pin)
        except FileNotFoundError:
            note(path, "Link target missing or could not be resolved.")
        except OSError:
            note(path, "Link target unreadable or could not be resolved.")
        except ValueError as exc:
            note(path, "Link target unverified: " + str(exc))

        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if file_identity(st) != file_identity(after):
            raise ValueError("Link changed during reading.")
        return entry

    def walk(fd, path, device, depth):
        check()
        before = os.fstat(fd)

        entries[str(path)] = metadata(before, "directory")

        with os.scandir(fd) as listing:
            for item in listing:
                visit()
                child = path / item.name

                if depth >= MAX_DEPTH:
                    note(path, "Directory depth limit reached.")
                    break

                try:
                    st = os.stat(
                        item.name, dir_fd=fd,
                        follow_symlinks=False
                    )

                    if st.st_dev != device:
                        note(child, "Filesystem boundary skipped.")
                        continue

                    if stat.S_ISLNK(st.st_mode):
                        entries[str(child)] = observe_link(fd, item.name, child, st)

                    elif stat.S_ISREG(st.st_mode):
                        entries[str(child)] = observe_file(
                            fd, item.name, st, child
                        )

                    elif stat.S_ISDIR(st.st_mode):
                        sub = os.open(
                            item.name, DIR_FLAGS, dir_fd=fd
                        )

                        try:
                            if file_identity(os.fstat(sub)) != file_identity(st):
                                raise ValueError("Directory changed before traversal.")

                            walk(sub, child, device, depth + 1)

                            current = os.stat(
                                item.name, dir_fd=fd,
                                follow_symlinks=False
                            )

                            if file_identity(current) != file_identity(os.fstat(sub)):
                                note(child, "Directory replaced during traversal.")

                        finally:
                            os.close(sub)

                    else:
                        note(child, OBSERVATION_FAILURE + "Special file skipped.")

                except (OSError, ValueError) as exc:
                    access_note(child, exc)

        if file_identity(before) != file_identity(os.fstat(fd)):
            note(path, "Directory changed during traversal.")

    try:
        for path in files:
            visit()

            try:
                parent = open_directory(path.parent)
            except FileNotFoundError:
                continue
            except OSError as exc:
                access_note(path, exc)
                continue

            try:
                try:
                    st = os.stat(
                        path.name, dir_fd=parent,
                        follow_symlinks=False
                    )
                except FileNotFoundError:
                    continue

                if stat.S_ISREG(st.st_mode):
                    entry = observe_file(parent, path.name, st, path)

                elif stat.S_ISLNK(st.st_mode):
                    entry = observe_link(parent, path.name, path, st)

                else:
                    note(path, OBSERVATION_FAILURE + "Expected regular file or link.")
                    continue

                check()

                verified = open_directory(path.parent)

                try:
                    current = os.stat(
                        path.name, dir_fd=verified,
                        follow_symlinks=False
                    )

                    if (
                        file_identity(os.fstat(parent))
                        != file_identity(os.fstat(verified))
                        or file_identity(st) != file_identity(current)
                    ):
                        raise ValueError(
                            "Startup file or parent replaced."
                        )

                    entries[str(path)] = entry

                finally:
                    os.close(verified)

            except (OSError, ValueError) as exc:
                access_note(path, exc)
            finally:
                os.close(parent)

        # Individual files have priority. Reserve a share of remaining
        # entries, bytes and wall time for every later root. Unused
        # allowances roll forward without raising any global limit.
        for index, root in enumerate(roots):
            time_end = deadline
            check()
            remaining = len(roots) - index
            entry_end = visited + (MAX_ENTRIES - visited) // remaining
            byte_end = total_bytes + (MAX_TOTAL - total_bytes) // remaining
            now = time.monotonic()
            time_end = now + (deadline - now) / remaining if remaining > 1 else deadline
            try:
                visit()
            except RootLimit as exc:
                access_note(root, exc)
                continue

            try:
                fd = open_directory(root)
            except FileNotFoundError:
                continue
            except (OSError, RootLimit) as exc:
                access_note(root, exc)
                continue

            try:
                walk(fd, root, os.fstat(fd).st_dev, 0)

                check()

                verified = open_directory(root)

                try:
                    if file_identity(os.fstat(fd)) != file_identity(os.fstat(verified)):
                        note(root, "Root directory replaced during traversal.")
                finally:
                    os.close(verified)

            except (OSError, RootLimit) as exc:
                access_note(root, exc)
            finally:
                os.close(fd)

    except InventoryLimit as exc:
        note("inventory", str(exc))

    return {
        "schema": 2,
        "roots": [str(root) for root in roots],
        "files": [str(path) for path in files],
        "entries": entries,
        "notes": notes,
        **({("overflow_gap_ids" if compact else "overflow_gaps"): sorted(overflow_gaps)}
           if scoped and overflow_gaps else {}),
        **({"overflow_failures": sorted(overflow_failures)} if overflow_failures else {}),
    }


def validate_persistence_inventory(inventory):
    """Validate version 2 persistence evidence before baseline use."""

    def reject(reason):
        raise ValueError("Invalid persistence inventory: " + reason)

    def valid_path(value):
        if (
            not isinstance(value, str)
            or not value
            or len(value) > 4096
            or "\x00" in value
        ):
            return False

        path = Path(value)

        return (
            path.anchor == "/"
            and path != Path("/")
            and ".." not in path.parts
            and str(path) == value
        )

    if not isinstance(inventory, dict):
        reject("expected object")

    if set(inventory) - {"overflow_failures", "overflow_gaps", "overflow_gap_ids"} != {
        "schema", "roots", "files", "entries", "notes"
    }:
        reject("unexpected fields")

    if type(inventory["schema"]) is not int or inventory["schema"] != 2:
        reject("unsupported schema")

    for key in ("roots", "files"):
        scope = inventory[key]

        if not isinstance(scope, list) or len(scope) > 128:
            reject("invalid scope")

        if not all(valid_path(path) for path in scope):
            reject("invalid scope path")

        if scope != sorted(set(scope)):
            reject("duplicate or unordered scope")

    roots = {Path(path) for path in inventory["roots"]}
    files = {Path(path) for path in inventory["files"]}

    entries = inventory["entries"]
    notes = inventory["notes"]

    if not isinstance(entries, dict) or len(entries) > MAX_ENTRIES:
        reject("invalid entry count")

    if (
        not isinstance(notes, list)
        or len(notes) > MAX_NOTES + 1
        or not all(
            isinstance(note, str)
            and 0 < len(note) <= 16384
            for note in notes
        )
    ):
        reject("invalid coverage notes")

    for field in ("overflow_failures", "overflow_gaps"):
        if field not in inventory:
            continue
        extra = inventory[field]
        if (not isinstance(extra, list) or not 0 < len(extra) <= MAX_ENTRIES + 256
                or len(notes) != MAX_NOTES + 1
                or notes[-1] not in ("Additional limitations omitted.", GAP_LIMIT)
                or not all(valid_path(path) for path in extra)
                or extra != sorted(set(extra))):
            reject("invalid overflow failures")
        if field == "overflow_gaps":
            if (notes[-1] == GAP_LIMIT or sum(len(value.encode('utf-8', 'surrogatepass')) for value in extra) > MAX_GAP_BYTES
                    or not set(inventory.get("overflow_failures", ())).issubset(extra)):
                reject("inconsistent overflow coverage")
        for value in extra:
            path = Path(value)
            if path not in files and path not in roots and roots.isdisjoint(path.parents):
                reject("failure outside declared scope")

    if "overflow_gap_ids" in inventory:
        ids = inventory["overflow_gap_ids"]
        if ("overflow_gaps" in inventory or not isinstance(ids, list)
                or not 0 < len(ids) <= MAX_ENTRIES + 256 or 40 * len(ids) > MAX_GAP_BYTES
                or len(notes) != MAX_NOTES + 1 or notes[-1] != "Additional limitations omitted."
                or not all(isinstance(k, str) and re.fullmatch(r"[0-9a-f]{40}", k) for k in ids)
                or ids != sorted(set(ids))
                or not {_gap_id(path) for path in inventory.get("overflow_failures", ())}.issubset(ids)):
            reject("invalid compact coverage index")

    def validate_metadata(entry):
        for key, maximum in (
            ("mode", 0o7777),
            ("uid", 2**32 - 1),
            ("gid", 2**32 - 1),
        ):
            value = entry[key]

            if type(value) is not int or not 0 <= value <= maximum:
                reject("invalid " + key)

        if entry["type"] == "file":
            digest = entry["sha256"]

            if (
                not isinstance(digest, str)
                or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)
            ):
                reject("invalid SHA-256")

    for name, entry in entries.items():
        if not valid_path(name):
            reject("invalid entry path")

        path = Path(name)

        if (
            path not in files
            and path not in roots
            and not any(root in path.parents for root in roots)
        ):
            reject("entry outside declared scope")

        if not isinstance(entry, dict):
            reject("invalid entry metadata")

        kind = entry.get("type")

        expected = {"type", "mode", "uid", "gid"}

        if kind == "file":
            expected.add("sha256")
        elif kind == "link":
            expected.add("target")
            if "resolved" in entry:
                expected.add("resolved")
                resolved = entry["resolved"]
                if (not isinstance(resolved, dict)
                        or resolved.get("type") != "file"
                        or set(resolved) != {"type", "mode", "uid", "gid", "sha256"}):
                    reject("invalid resolved link evidence")
        elif kind == "unreadable":
            if "size" in entry:
                expected.add("size")
                if type(entry["size"]) is not int or not MAX_FILE < entry["size"] < 2**63:
                    reject("invalid oversized file length")
            if not notes:
                reject("unreadable file without coverage warning")
        elif kind != "directory":
            reject("unknown entry type")

        if set(entry) != expected:
            reject("unexpected entry fields")

        if path in roots and kind != "directory":
            reject("invalid root type")

        if path in files and kind == "directory":
            reject("invalid individual file type")

        validate_metadata(entry)
        if kind == "link" and "resolved" in entry:
            validate_metadata(entry["resolved"])

        if kind == "link":
            target = entry["target"]

            if (
                not isinstance(target, str)
                or not 0 < len(target) <= 4096
                or "\x00" in target
            ):
                reject("invalid link target")



def persistence_metrics(current):
    return {
        "schema": 2,
        "directories": len(current["roots"]),
        "individual_files": len(current["files"]),
        "observed": len(current["entries"]),
        "current_limitations": len(current["notes"]),
        "previous_limitations": None,
        "compared": False,
        "added": None,
        "removed": None,
        "changed": None,
    }


def compare_persistence(current, baseline):
    """Compare compatible inventories without overstating coverage."""

    name = "Startup persistence inventory"
    metrics = persistence_metrics(current)

    def result(status, detail):
        return {
            "name": name,
            "status": status,
            "detail": detail,
            "persistence": metrics
        }

    def summarize(paths):
        if not paths:
            return "none"

        shown = ", ".join(repr(path) for path in paths[:20])

        if len(paths) > 20:
            shown += f" (+{len(paths) - 20} more)"

        return shown

    def coverage(label, notes):
        if not notes:
            return ""

        return (
            f"\n{label}: {len(notes)} limitation(s)"
            f"\n{summarize(notes)}"
        )

    validate_persistence_inventory(current)

    entries = current["entries"]
    notes = current["notes"]

    summary = (
        f"Observed entries: {len(entries)}"
        f"\nConfigured directories: {len(current['roots'])}"
        f"\nConfigured individual files: {len(current['files'])}"
    )

    old = (baseline or {}).get("persistence_v2")

    if old is None:
        message = "No compatible persistence v2 baseline."

        if "persistence_v1" in (baseline or {}):
            message += (
                " Legacy inventory retained; expanded coverage "
                "requires a separately reviewed reference."
            )

        return result(
            "NOT CHECKED",
            message + "\n" + summary
            + coverage("Current coverage", notes)
        )

    try:
        validate_persistence_inventory(old)
    except ValueError:
        return result(
            "NOT CHECKED",
            "Invalid persistence v2 baseline inventory."
        )

    if (
        old["roots"] != current["roots"]
        or old["files"] != current["files"]
    ):
        return result(
            "NOT CHECKED",
            "Persistence scan scope differs from baseline. "
            "Inventories cannot be directly compared.\n"
            + summary + coverage("Current coverage", notes)
        )

    previous = old["entries"]

    added = sorted(entries.keys() - previous.keys())
    removed = sorted(previous.keys() - entries.keys())

    changed = sorted(
        path for path in entries.keys() & previous.keys()
        if entries[path] != previous[path]
    )

    metrics.update(
        compared=True,
        previous_limitations=len(old["notes"]),
        added=len(added),
        removed=len(removed),
        changed=len(changed),
    )

    # Legacy inventories can contain only link text. Matching text
    # alone is insufficient evidence for a clean comparison.
    def masked(path, item):
        return item.get("target") == "/dev/null" and "systemd" in Path(path).parts

    unresolved = sorted(path for path, item in entries.items()
                        if item["type"] == "link" and "resolved" not in item and not masked(path, item))
    legacy_links = sorted(path for path, item in previous.items()
                          if item["type"] == "link" and "resolved" not in item and not masked(path, item))
    incomplete = bool(notes or old["notes"] or unresolved or legacy_links)

    # A stable unreadable file still has a known path. Other limitations
    # (including legacy or truncated notes) may imply missing entries.
    # Notes emitted by note() have a quoted absolute path. Legacy or
    # unscoped limitations conservatively apply to the whole inventory.
    import ast
    gaps = set()
    lost = set()
    prior_failures = {repr(path) for path in old.get("overflow_failures", ())}
    failures = set(current.get("overflow_failures", ()))
    for message in old["notes"]:
        match = NOTE_PATH.match(message)
        if match and message.startswith(OBSERVATION_FAILURE, match.end()):
            prior_failures.add(match.group(1))
    gap_ids = set(current.get("overflow_gap_ids", ()))
    global_gap = False
    for message in notes:
        if message == "Additional limitations omitted." and gap_ids:
            continue
        if message == "Additional limitations omitted." and current.get("overflow_gaps"):
            gaps.update(map(Path, current["overflow_gaps"]))
            continue
        if message == CONTENT_ONLY:
            continue
        try:
            match = NOTE_PATH.match(message)
            if not match:
                raise ValueError
            quoted = match.group(1)
            path = ast.literal_eval(quoted)
            if type(path) is not str or not path.startswith("/") or repr(path) != quoted:
                raise ValueError
            gaps.add(Path(path))
            # A failed observation at this exact path can establish loss
            # of verification, never deletion of its unseen descendants.
            if message.startswith(OBSERVATION_FAILURE, match.end()):
                failures.add(path)
        except (ValueError, SyntaxError, RecursionError):
            global_gap = True
            continue
    for path in failures:
        kind = previous.get(path, {}).get("type")
        if kind in ("file", "directory", "link", "unreadable") and (
                path not in entries or (kind == "directory" and repr(path) not in prior_failures)):
            lost.add(path)
    def covered(path):
        for item in (path, *path.parents):
            if item in gaps or (gap_ids and _gap_id(item) in gap_ids):
                return False
        return True

    confirmed_missing = not global_gap and any(covered(Path(path)) for path in removed)
    if gap_ids:
        metrics["compact_coverage"] = True
        summary += "\nCompact coverage index active."
        if confirmed_missing:
            summary += "\nAt least one baseline entry is missing outside recorded coverage gaps."

    # An exhausted index cannot prove deletion. Escalate a missing
    # reference entry without treating every noisy inventory as a change.
    uncertain_loss = bool(removed and len(notes) == MAX_NOTES + 1 and notes[-1] == GAP_LIMIT)
    if added or changed or confirmed_missing or lost or uncertain_loss:
        status = "REVIEW"
    elif incomplete:
        status = "NOT CHECKED"
    else:
        status = "NO CHANGE"

    detail = (
        summary
        + f"\nAdded / newly observed ({len(added)}): "
        + summarize(added)
        + f"\nRemoved / not observed ({len(removed)}): "
        + summarize(removed)
        + f"\nChanged ({len(changed)}): "
        + summarize(changed)
        + coverage("Previous coverage", old["notes"])
        + coverage("Current coverage", notes)
    )

    if uncertain_loss:
        metrics["index_exhausted"] = True
        detail += ("\nCoverage index full. Previously recorded entries were not observed. "
                   "Review these paths. Deletion could not be confirmed.")
    if lost:
        detail += "\nPath verification lost (cause unknown): " + summarize(sorted(lost))
    if unresolved:
        detail += "\nUnverified link targets: " + summarize(unresolved)
    if legacy_links:
        detail += "\nBaseline link targets without verified contents: " + summarize(legacy_links)
    newly_verified = [path for path in legacy_links
                      if "resolved" in entries.get(path, {})]
    if newly_verified:
        detail += ("\nNew link target evidence is available. The previous "
                   "contents are unknown: " + summarize(newly_verified))

    unreadable = sorted(
        path for path, entry in entries.items() if entry["type"] == "unreadable"
    )
    if unreadable:
        detail += f"\nUnreadable files ({len(unreadable)}): " + summarize(unreadable)

    if incomplete:
        detail += (
            "\nCoverage is incomplete. Newly observed or missing "
            "entries do not necessarily indicate filesystem changes."
        )

    detail += (
        "\nSelected startup locations only. "
        "Changes may be legitimate; matching evidence does not "
        "establish that the system is clean."
    )

    return result(status, detail)


def persistence_reference_gate(snapshot, baseline, fingerprint, rejected=False):
    """Check caller-established reference trust and device identity."""

    if baseline is None:
        return None

    if rejected or not fingerprint:
        return (
            "NOT CHECKED",
            "Persistence comparison requires a verified signed baseline."
        )

    def valid_identity(value):
        return (
            isinstance(value, str)
            and len(value) == 64
            and all(c in "0123456789abcdef" for c in value)
        )

    current = snapshot.get("identity")
    previous = baseline.get("identity")

    if not valid_identity(current) or not valid_identity(previous):
        return (
            "NOT CHECKED",
            "Device identity could not be verified."
        )

    if current != previous:
        return (
            "REVIEW",
            "Device identity differs from the signed baseline. "
            "Persistence inventories were not compared."
        )

    return None


def compare_snapshot_persistence(
    snapshot, baseline, fingerprint=None, rejected=False
):
    current = snapshot["persistence_v2"]
    validate_persistence_inventory(current)

    blocked = persistence_reference_gate(
        snapshot, baseline, fingerprint, rejected
    )

    if blocked is not None:
        status, message = blocked

        return {
            "name": "Startup persistence inventory",
            "status": status,
            "persistence": persistence_metrics(current),
            "detail": message + (
                f"\nObserved entries: {len(current['entries'])}"
                f"\nCoverage limitations: {len(current['notes'])}"
            )
        }

    return compare_persistence(current, baseline)
