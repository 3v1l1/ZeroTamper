"""Device-wide GPU activity context from local driver counters."""
import re
from pathlib import Path
from .package_exec import run_bounded
from .trusted_exec import find_executable

NAME = "GPU activity"
LIMIT = 16


def percent(value):
    if not re.fullmatch(rb"[0-9]{1,3}", value) or int(value) > 100:
        raise ValueError("Invalid utilization")
    return int(value)


def nvidia(output):
    if not output or len(output) > 2048 or not output.endswith(b"\n"):
        raise ValueError("Missing or truncated GPU response")
    values = {}
    for line in output.splitlines():
        match = re.fullmatch(rb"([0-9]{1,4}),[ \t]*(N/A|\[N/A\]|[0-9]{1,3})", line)
        if not match:
            raise ValueError("Unexpected GPU response")
        index = int(match[1])
        if index in values or len(values) >= LIMIT:
            raise ValueError("Duplicate or excessive GPU records")
        values[index] = None if b"N/A" in match[2] else percent(match[2])
    return values


def gpu_result(root=Path("/sys/class/drm"), *, context=None):
    lines, notes = [], []
    try:
        tool = find_executable("nvidia-smi")
        if tool:
            result = run_bounded([tool, "--query-gpu=index,utilization.gpu",
                                  "--format=csv,noheader,nounits"], timeout=4)
            if result.incomplete or result.returncode or result.stderr:
                notes.append("NVIDIA query failed, timed out or returned diagnostics.")
            else:
                for index, busy in nvidia(result.stdout).items():
                    if busy is None:
                        notes.append(f"NVIDIA GPU {index} utilization unavailable.")
                    else:
                        if context is not None:
                            context.gpu(busy)
                        lines.append(f"NVIDIA GPU {index}: {busy}% busy.")
        else:
            notes.append("Trusted nvidia-smi unavailable.")
    except (ValueError, OSError, RuntimeError):
        notes.append("NVIDIA activity could not be read reliably.")
    try:
        count = 0
        for card in root.iterdir():
            if not re.fullmatch(r"card[0-9]{1,5}", card.name):
                continue
            count += 1
            if count > LIMIT:
                notes.append("DRM device limit reached.")
                break
            device = card / "device"
            try:
                with (device / "vendor").open("rb") as stream:
                    vendor = stream.read(32).strip()
                if vendor == b"0x10de":
                    continue
                if vendor != b"0x1002":
                    notes.append(f"{card.name} has no supported sampling method.")
                    continue
                with (device / "gpu_busy_percent").open("rb") as stream:
                    busy = percent(stream.read(32).strip())
                if context is not None:
                    context.gpu(busy)
                lines.append(f"AMD {card.name}: {busy}% busy.")
            except (ValueError, OSError):
                notes.append(f"{card.name} activity unavailable.")
    except OSError:
        notes.append("DRM inventory unavailable.")
    if context is not None and any(note != "Trusted nvidia-smi unavailable." for note in notes):
        context.incomplete.add("GPU")
    detail = lines + notes + ["One device-wide reading per available GPU. Games, rendering and other work can raise utilization. "
                              "This sample cannot identify a process or establish mining."]
    return dict(name=NAME, status="INFO" if lines else "NOT CHECKED", detail="\n".join(detail))
