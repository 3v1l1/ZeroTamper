"""Bounded archive extraction and atomic restoration."""

import contextlib
import ctypes
import os
import shutil
import tarfile
import tempfile
from pathlib import Path
from .vault_control import checkpoint, transfer_timeout


def publish_noreplace(source, target):
    """Linux atomic rename with no replacement, including concurrent destinations."""
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, 'renameat2', None)
    if rename is None:
        raise RuntimeError('Safe no-overwrite publishing is unavailable on this system.')
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(source), -100, os.fsencode(target), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(target))



def publish_folder(source, target):
    publish_noreplace(source, target)


ARCHIVE_MAX_FILE = 8 * 1024**3
ARCHIVE_MAX_TOTAL = 20 * 1024**3
ARCHIVE_MAX_ENTRIES = 50000
ARCHIVE_MAX_DEPTH = 32
ARCHIVE_MAX_PATH = 4096
ARCHIVE_DISK_RESERVE = 512 * 1024**2



ARCHIVE_MAX_METADATA = 64 * 1024
ARCHIVE_MAX_METADATA_TOTAL = 64 * 1024**2
ARCHIVE_MAX_METADATA_DEPTH = 8
ARCHIVE_MAX_STREAM = 20 * 1024**3 + 256 * 1024**2
ARCHIVE_MAX_SECONDS = 600


class BoundedArchiveInfo(tarfile.TarInfo):
    """Apply limits before tarfile processes extended metadata."""

    def _proc_member(self, tar):
        metadata = self.type in (
            tarfile.XHDTYPE,
            tarfile.GNUTYPE_LONGNAME,
        )

        if self.type == tarfile.XGLTYPE:
            raise ValueError(
                'Global archive metadata is unsupported.'
            )

        if not metadata and self.type not in (
            tarfile.REGTYPE,
            tarfile.AREGTYPE,
            tarfile.CONTTYPE,
            tarfile.DIRTYPE,
        ):
            raise ValueError(
                'Archive contains an unsupported or unsafe entry.'
            )

        count = getattr(tar, '_zt_header_count', 0) + 1
        tar._zt_header_count = count

        if count > ARCHIVE_MAX_ENTRIES * 2:
            raise ValueError('Archive header count limit exceeded.')

        depth = getattr(tar, '_zt_metadata_depth', 0)

        if metadata:
            if not 0 <= self.size <= ARCHIVE_MAX_METADATA:
                raise ValueError('Archive metadata size limit exceeded.')

            total = (
                getattr(tar, '_zt_metadata_total', 0)
                + self.size
            )

            if total > ARCHIVE_MAX_METADATA_TOTAL:
                raise ValueError('Combined metadata limit exceeded.')

            if depth >= ARCHIVE_MAX_METADATA_DEPTH:
                raise ValueError('Metadata nesting limit exceeded.')

            tar._zt_metadata_total = total
            tar._zt_metadata_depth = depth + 1

        try:
            return super()._proc_member(tar)
        finally:
            tar._zt_metadata_depth = depth

    def _proc_gnusparse_00(self, *args, **kwargs):
        raise ValueError('Sparse archives are unsupported.')

    def _proc_gnusparse_01(self, *args, **kwargs):
        raise ValueError('Sparse archives are unsupported.')

    def _proc_gnusparse_10(self, *args, **kwargs):
        raise ValueError('Sparse archives are unsupported.')


class BoundedArchiveReader:
    """Bound sequential decompression before returning data."""

    def __init__(self, stream):
        import time

        self.stream = stream
        self.total = 0
        self.clock = time.monotonic
        self.started = self.clock()
        self.deadline = self.started + ARCHIVE_MAX_SECONDS

    def read(self, size):
        import gzip

        checkpoint()
        if self.clock() >= self.deadline:
            raise ValueError('Archive processing deadline exceeded.')

        if size < 0 or size > 1024 * 1024:
            raise ValueError('Unbounded archive read rejected.')

        remaining = ARCHIVE_MAX_STREAM - self.total

        try:
            data = self.stream.read(
                min(size, remaining + 1)
            )
        except (gzip.BadGzipFile, EOFError) as exc:
            raise tarfile.ReadError(
                'Invalid or truncated compressed archive.'
            ) from exc

        self.total += len(data)
        self.deadline = self.started + transfer_timeout(self.total, ARCHIVE_MAX_SECONDS)

        if self.total > ARCHIVE_MAX_STREAM:
            raise ValueError('Decompressed archive limit exceeded.')

        checkpoint()
        if self.clock() >= self.deadline:
            raise ValueError('Archive processing deadline exceeded.')

        return data


@contextlib.contextmanager
def bounded_archive(archive):
    import gzip

    required_hooks = (
        '_proc_member',
        '_proc_gnusparse_00',
        '_proc_gnusparse_01',
        '_proc_gnusparse_10',
    )

    if not all(
        callable(getattr(tarfile.TarInfo, name, None))
        for name in required_hooks
    ):
        raise RuntimeError(
            'Unsupported archive parser version.'
        )

    with gzip.open(archive, 'rb') as compressed:
        reader = BoundedArchiveReader(compressed)

        with tarfile.open(
            fileobj=reader,
            mode='r|',
            tarinfo=BoundedArchiveInfo,
        ) as tar:
            yield tar

        # Consume the remaining compressed stream to validate
        # gzip termination and enforce the decompression budget.
        while reader.read(1024 * 1024):
            pass


def _private_directory(path):
    # Only adjust directories just created inside our private staging area.
    # Do not change the process-wide umask in a threaded desktop application.
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        if path.is_symlink() or not path.is_dir():
            raise
    else:
        path.chmod(0o700)


def extract_private_folder(archive, workspace):
    """Restore regular files and directories with bounded resources."""
    root_name = None
    root_is_dir = False

    seen = set()
    nodes = set()
    total = 0

    def check_disk(required=0):
        free = shutil.disk_usage(workspace).free

        if free < required + ARCHIVE_DISK_RESERVE:
            raise ValueError(
                'Insufficient disk space for safe folder restoration.'
            )

    check_disk()

    with bounded_archive(archive) as tar:
        for member in tar:
            checkpoint()

            name = (
                member.name.rstrip('/')
                if member.isdir()
                else member.name
            )

            parts = name.split('/')

            if (
                not name
                or name.startswith('/')
                or any(p in ('', '.', '..') for p in parts)
            ):
                raise ValueError('Unsafe archive path.')

            if len(os.fsencode(name)) > ARCHIVE_MAX_PATH:
                raise ValueError('Archive path length limit exceeded.')

            if len(parts) > ARCHIVE_MAX_DEPTH:
                raise ValueError('Archive nesting limit exceeded.')

            if any(len(os.fsencode(p)) > 255 for p in parts):
                raise ValueError('Archive filename too long.')

            if not (
                member.isdir() or member.isreg()
            ) or member.issparse():
                raise ValueError(
                    'Archive contains a link, sparse file or special entry.'
                )

            if root_name is None:
                root_name = parts[0]

            if parts[0] != root_name or name in seen:
                raise ValueError(
                    'Archive must contain one folder with unique paths.'
                )

            if len(seen) >= ARCHIVE_MAX_ENTRIES:
                raise ValueError('Archive entry limit exceeded.')

            seen.add(name)

            # Include implicitly created parent directories.
            for index in range(1, len(parts) + 1):
                nodes.add('/'.join(parts[:index]))

                if len(nodes) > ARCHIVE_MAX_ENTRIES:
                    raise ValueError('Archive filesystem entry limit exceeded.')

            if len(parts) == 1:
                if not member.isdir():
                    raise ValueError('Expected an archived folder.')

                root_is_dir = True

            if member.size < 0:
                raise ValueError('Invalid archive entry size.')

            if member.isdir() and member.size != 0:
                raise ValueError('Invalid directory entry size.')

            if member.size > ARCHIVE_MAX_FILE:
                raise ValueError('Individual file size limit exceeded.')

            if total + member.size > ARCHIVE_MAX_TOTAL:
                raise ValueError('Total extraction size limit exceeded.')

            check_disk(member.size)

            path = workspace.joinpath(*parts)

            # mkdir(parents=True) applies mode only to the last directory.
            # Parents may be implicit or appear later in the archive.
            current = workspace
            for part in (parts if member.isdir() else parts[:-1]):
                current = current / part
                _private_directory(current)
            if member.isdir():
                continue

            inp = tar.extractfile(member)

            if inp is None:
                raise ValueError('Unable to read archive entry.')

            written = 0

            with inp, os.fdopen(
                os.open(
                    path,
                    os.O_WRONLY | os.O_CREAT |
                    os.O_EXCL | os.O_NOFOLLOW,
                    0o600
                ),
                'wb'
            ) as out:

                os.fchmod(out.fileno(), 0o600)
                while written < member.size:
                    checkpoint()
                    block = inp.read(
                        min(1024 * 1024, member.size - written)
                    )

                    if not block:
                        raise ValueError('Truncated archive entry.')

                    if len(block) > member.size - written:
                        raise ValueError('Archive entry size mismatch.')

                    check_disk(len(block))

                    out.write(block)
                    written += len(block)

            total += written

    if not root_is_dir:
        raise ValueError('No archived root folder found.')

    return workspace / root_name



def restore_folder(args, target, *, source, password=None, vault_crypt):
    target = Path(target).absolute()
    if os.path.lexists(target): raise FileExistsError('Destination already exists. Choose a new folder name.')
    with tempfile.TemporaryDirectory(prefix='.zerotamper-restore-', dir=target.parent) as temp:
        work = Path(temp)
        work.chmod(0o700)
        # Finish and authenticate the age operation before extracting any entries.
        archive = work / 'archive.tar.gz'
        available = (
            shutil.disk_usage(work).free - ARCHIVE_DISK_RESERVE
        )

        if available <= 0:
            raise ValueError(
                'Insufficient disk space for safe archive decryption.'
            )

        output_limit = min(
            ARCHIVE_MAX_STREAM + 64 * 1024**2,
            available
        )

        vault_crypt(
            args, archive, source=source,
            password=password, encrypt=False,
            output_limit=output_limit
        )
        unpack = work / 'unpacked'
        _private_directory(unpack)
        root = extract_private_folder(archive, unpack)
        checkpoint()
        publish_folder(root, target)
    return str(target)


def folder_manifest(folder):
    """Check the GNU tar tree against restore limits without reading file data."""
    import stat
    import time

    deadline = time.monotonic() + ARCHIVE_MAX_SECONDS
    manifest = {}
    payload = metadata = stream = 0
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC

    def blocks(n):
        return ((n + 511) // 512) * 512

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                info.st_size, info.st_ctime_ns, info.st_mtime_ns)

    def visit(parent, leaf, name, depth):
        nonlocal payload, metadata, stream
        checkpoint()

        def reject(reason):
            raise ValueError(f'Cannot archive {ascii(name)}: {reason}.')

        if time.monotonic() >= deadline:
            reject('folder check timed out')
        if len(manifest) >= ARCHIVE_MAX_ENTRIES:
            reject('archive entry limit exceeded')
        if depth > ARCHIVE_MAX_DEPTH:
            reject('archive nesting limit exceeded')
        length = len(os.fsencode(name))
        if length > ARCHIVE_MAX_PATH or len(os.fsencode(leaf)) > 255:
            reject('archive path length limit exceeded')

        info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        directory = stat.S_ISDIR(info.st_mode)
        if stat.S_ISLNK(info.st_mode):
            reject('symbolic links cannot be restored')
        if not directory:
            if not stat.S_ISREG(info.st_mode):
                reject('special files cannot be restored')
            if info.st_nlink != 1:
                reject('hard-linked files cannot be restored')

        size = 0 if directory else info.st_size
        if not 0 <= size <= ARCHIVE_MAX_FILE:
            reject('individual file size limit exceeded')
        payload += size
        if payload > ARCHIVE_MAX_TOTAL:
            reject('combined file size limit exceeded')

        # GNU tar adds a slash for directories, and a long-name record
        # with a terminating NUL for names exceeding the header field.
        length += int(directory)
        if length > 100:
            extra = length + 1
            metadata += extra
            if (extra > ARCHIVE_MAX_METADATA or metadata > ARCHIVE_MAX_METADATA_TOTAL
                    or ARCHIVE_MAX_METADATA_DEPTH < 1):
                reject('archive metadata limit exceeded')
            stream += 512 + blocks(extra)
        stream += 512 + blocks(size)
        # Two end blocks, padded to a GNU tar record of 20 blocks.
        if ((stream + 1024 + 10239) // 10240) * 10240 > ARCHIVE_MAX_STREAM:
            reject('decompressed archive limit exceeded')

        manifest[name] = identity(info)
        if directory:
            fd = os.open(leaf, flags, dir_fd=parent)
            try:
                if identity(os.fstat(fd)) != manifest[name]:
                    reject('directory changed before inspection')
                with os.scandir(fd) as entries:
                    for child in entries:
                        visit(fd, child.name, name + '/' + child.name, depth + 1)
                if identity(os.fstat(fd)) != manifest[name]:
                    reject('directory changed during inspection')
            finally:
                os.close(fd)

    folder = Path(folder)
    parent = os.open(folder.parent, flags)
    try:
        visit(parent, folder.name, folder.name, 1)
    finally:
        os.close(parent)
    return manifest
