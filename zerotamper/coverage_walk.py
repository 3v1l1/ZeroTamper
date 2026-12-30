"""Metadata-only walk for content ClamAV would skip without saying so."""
import errno
import os
import stat
import time

PATH_LIMIT = 4096
SUBVOLUME_LIMIT = 256
PENDING_LIMIT = 8192
SAMPLE_LIMIT = 10


def walk_coverage(targets, excluded, is_btrfs, *, cancelled, deadline, cancel_error,
                  observe_path=None, on_denied_open=None):
    """Return (subvolume_targets, problem_count, problem_samples).

    Never follows symlinks and never opens regular files. Excluded mount points
    are skipped by name, before any call that could touch them.
    """
    extra, samples = [], []
    problems = 0
    excluded = set(excluded)
    roots = [str(target) for target in targets]
    known = set(roots)

    def problem(path, reason):
        nonlocal problems
        problems += 1
        if len(samples) < SAMPLE_LIMIT:
            samples.append(f"{ascii(path)[:200]}: {reason}")

    stack = []
    for root in roots:
        try:
            info = os.lstat(root)
        except FileNotFoundError:
            continue  # The engine reports a missing target as an error itself.
        except OSError:
            problem(root, "could not inspect target")
            continue
        if stat.S_ISDIR(info.st_mode):
            stack.append((root, info.st_dev, info.st_ino))

    while stack:
        if cancelled():
            raise cancel_error()
        if time.monotonic() >= deadline:
            problem(stack[-1][0], "coverage check reached its time limit")
            break
        path, device, inode = stack.pop()
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            # Only a denial opening the directory, never a partial listing.
            if exc.errno in (errno.EACCES, errno.EPERM):
                if on_denied_open is not None:
                    on_denied_open()
                problem(path, "directory access denied")
            else:
                problem(path, "directory unreadable or changed")
            continue
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (device, inode):
                problem(path, "directory changed during coverage check")
                continue
            if not os.access(".", os.X_OK, dir_fd=fd):
                problem(path, "directory is not searchable")
                continue
            overflow = False
            with os.scandir(fd) as listing:
                for count, entry in enumerate(listing):
                    if not count % 256:
                        if cancelled():
                            raise cancel_error()
                        if time.monotonic() >= deadline:
                            problem(path, "coverage check reached its time limit")
                            return extra, problems, samples
                    child = path.rstrip("/") + "/" + entry.name
                    if observe_path is not None and "\n" in child:
                        observe_path(child)
                    if len(os.fsencode(child)) >= PATH_LIMIT:
                        problem(child, "path too long for the scanner")
                        continue
                    try:
                        if child in excluded or not entry.is_dir(follow_symlinks=False):
                            continue
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        problem(child, "could not inspect")
                        continue
                    if child in known:
                        continue
                    if info.st_dev != device:
                        if is_btrfs(child) and info.st_ino == 256:
                            if len(extra) >= SUBVOLUME_LIMIT:
                                problem(child, "Btrfs subvolume limit reached")
                                continue
                            extra.append(child)
                            known.add(child)
                        elif is_btrfs(child) and info.st_ino == 2:
                            # Placeholder left in a snapshot for a nested subvolume.
                            try:
                                placeholder = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY |
                                                      os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                                try:
                                    actual = os.fstat(placeholder)
                                    with os.scandir(placeholder) as inside:
                                        if (actual.st_dev != info.st_dev or actual.st_ino != 2
                                                or next(inside, None) is not None):
                                            problem(child, "unexpected snapshot placeholder")
                                finally:
                                    os.close(placeholder)
                            except OSError:
                                problem(child, "could not inspect")
                            continue
                        else:
                            problem(child, "unexplained filesystem boundary")
                            continue
                    if len(stack) >= PENDING_LIMIT:
                        if not overflow:
                            problem(path, "coverage check reached its pending directory limit")
                            overflow = True
                        continue
                    stack.append((child, info.st_dev, info.st_ino))
        except OSError:
            problem(path, "directory listing interrupted")
        finally:
            os.close(fd)
    return extra, problems, samples
