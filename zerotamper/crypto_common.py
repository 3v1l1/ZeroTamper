"""Shared cryptographic input and output utilities."""

import errno
import os
import tempfile
from pathlib import Path
from .vault_control import checkpoint


def check_passphrase(value, encrypt=False):
    raw = value.encode('utf-8')
    if not raw or len(raw) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Use a nonempty passphrase without control characters (max 512 UTF-8 bytes).')
    if encrypt and len(value) < 12:
        raise ValueError('Use at least 12 characters; several random words are better.')
    return raw

def protected_output(target, producer):
    """Request private staging and publish completed data without replacing a destination."""
    dest = Path(target).absolute()
    if os.path.lexists(dest): raise FileExistsError('Destination already exists. Choose a new filename.')
    fd, temp = tempfile.mkstemp(prefix='.zerotamper-', dir=dest.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            os.fchmod(out.fileno(), 0o600)
            checkpoint()
            producer(out)
            checkpoint()
            out.flush(); os.fsync(out.fileno())
        checkpoint()
        try:
            os.link(temp, dest)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS):
                raise
            # Staging and destination share a filesystem. The kernel
            # checks for concurrent destinations as part of the rename.
            from .archive import publish_noreplace
            checkpoint()
            publish_noreplace(temp, dest)
            temp = None
    finally:
        if temp is not None:
            os.unlink(temp)
    return str(dest)
