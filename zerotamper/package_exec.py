"""Bounded execution for read-only package verification."""

import math
import os
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass

from .malware import ScanCancelled
from .package_integrity import OUTPUT_LIMIT
from .trusted_exec import (
    require_executable,
    trusted_argv,
    trusted_popen,
)


@dataclass(frozen=True)
class PackageExecution:
    returncode: int
    stdout: bytes
    stderr: bytes
    incomplete: bool
    reason: str


def process_exited(child):
    """Observe completion without reaping the process leader."""

    return os.waitid(
        os.P_PID,
        child.pid,
        os.WEXITED | os.WNOHANG | os.WNOWAIT,
    ) is not None


def stop_process(child):
    """Terminate the process group before reaping its leader."""

    if child.returncode is not None:
        raise RuntimeError(
            "Package process was already reaped."
        )

    # Confirm the leader is still our child.
    # Its PID remains reserved until wait() reaps it.
    process_exited(child)

    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass

    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "Package verification process could not be reaped."
        ) from exc


def run_bounded(args, *, cancelled=lambda: False, timeout=30):
    """Run a trusted command with bounded output and cancellation."""

    if (
        type(timeout) not in (int, float)
        or not math.isfinite(timeout)
        or not 0 < timeout <= 120
    ):
        raise ValueError("Invalid package execution timeout.")

    if cancelled():
        raise ScanCancelled()

    argv = [
        require_executable("prlimit"),
        f"--fsize={OUTPUT_LIMIT}:{OUTPUT_LIMIT}",
        "--",
        *trusted_argv(args),
    ]

    reason = ""
    deadline = time.monotonic() + timeout

    with (
        tempfile.TemporaryFile(dir="/tmp") as out,
        tempfile.TemporaryFile(dir="/tmp") as err,
    ):
        child = trusted_popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            cwd="/",
            start_new_session=True,
        )

        try:
            while not process_exited(child):
                if cancelled():
                    raise ScanCancelled()

                if (
                    os.fstat(out.fileno()).st_size >= OUTPUT_LIMIT
                    or os.fstat(err.fileno()).st_size >= OUTPUT_LIMIT
                ):
                    reason = "Command output limit reached."
                    break

                if time.monotonic() >= deadline:
                    reason = "Package verification timed out."
                    break

                time.sleep(0.05)

        finally:
            stop_process(child)

        if cancelled():
            raise ScanCancelled()

        out.seek(0)
        err.seek(0)

        stdout = out.read(OUTPUT_LIMIT)
        stderr = err.read(OUTPUT_LIMIT)

        if (
            len(stdout) >= OUTPUT_LIMIT
            or len(stderr) >= OUTPUT_LIMIT
        ):
            reason = "Command output limit reached."

        if child.returncode is None:
            raise RuntimeError("Missing package execution status.")

        if child.returncode < 0 and not reason:
            reason = "Package verification terminated by signal."

        return PackageExecution(
            returncode=child.returncode,
            stdout=stdout,
            stderr=stderr,
            incomplete=bool(reason),
            reason=reason,
        )
