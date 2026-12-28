"""Cooperative cancellation scoped to one Vault worker."""
from contextlib import contextmanager
from contextvars import ContextVar


class VaultCancelled(Exception):
    pass


_probe = ContextVar("vault_cancel_probe", default=None)


@contextmanager
def operation(probe):
    token = _probe.set(probe)
    try:
        checkpoint()
        yield
    finally:
        _probe.reset(token)


def managed():
    return _probe.get() is not None


def checkpoint():
    probe = _probe.get()
    if probe is not None and probe():
        raise VaultCancelled()


def transfer_timeout(size, base=600):
    """Add one second per full 4 MiB, capped at two hours per stage."""
    return min(7200, base + max(0, size) // (4 * 1024**2))
