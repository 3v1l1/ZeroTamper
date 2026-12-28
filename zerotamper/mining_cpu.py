"""Bounded process CPU context. Never use CPU load as a mining verdict."""
import os
import time
from pathlib import Path

NAME = "Process CPU activity"
MAX_PIDS = 8192
INTERVAL = 0.5
THRESHOLD = 80
MAX_ROWS = 8


def parse_stat(raw, pid):
    """Read Linux proc_pid_stat fields 14, 15 and 22 after the final comm delimiter."""
    prefix, sep, tail = raw.rpartition(b") ")
    if not sep or not prefix.startswith(str(pid).encode("ascii") + b" ("):
        raise ValueError("Invalid process record")
    fields = tail.split()
    if len(fields) < 20 or not all(fields[i].isdigit() for i in (11, 12, 19)):
        raise ValueError("Invalid process counters")
    return int(fields[19]), int(fields[11]) + int(fields[12])


def sample(root, pid):
    with (root / pid / "stat").open("rb", buffering=0) as stream:
        raw = stream.read(4096)
    stamp = time.monotonic()
    start, ticks = parse_stat(raw, pid)
    return start, ticks, stamp


def rates(points, hz):
    if len(points) != 3 or hz <= 0:
        return None
    values = []
    for (start, ticks, stamp), (next_start, total, end) in zip(points, points[1:]):
        if start != next_start or total < ticks or end <= stamp:
            return None
        values.append(100 * (total - ticks) / (hz * (end - stamp)))
    return values


def cpu_result(root=Path("/proc"), *, budget=2.5, context=None):
    deadline = time.monotonic() + budget
    notes = []
    samples = {}
    busy = []
    complete = 0
    try:
        hz = os.sysconf("SC_CLK_TCK")
        if hz <= 0:
            raise ValueError("No clock frequency")
        with os.scandir(root) as entries:
            for entry in entries:
                if time.monotonic() >= deadline:
                    raise TimeoutError
                if not entry.name.isascii() or not entry.name.isdecimal():
                    continue
                if len(samples) >= MAX_PIDS:
                    notes.append("Process limit reached.")
                    break
                samples[entry.name] = []
        for step in range(3):
            if step:
                if not any(len(points) == step for points in samples.values()):
                    break
                if time.monotonic() + INTERVAL >= deadline:
                    raise TimeoutError
                time.sleep(INTERVAL)
            for pid, points in samples.items():
                if len(points) != step:
                    continue
                if time.monotonic() >= deadline:
                    raise TimeoutError
                try:
                    points.append(sample(root, pid))
                except (OSError, ValueError):
                    continue
                if step == 2:
                    values = rates(points, hz)
                    if values is not None:
                        complete += 1
                        if min(values) >= THRESHOLD:
                            if context is not None:
                                context.sample_cpu(pid, points[0][0])
                            busy.append((min(values), pid, values))
    except TimeoutError:
        notes.append("Sampling time limit reached.")
    except (OSError, ValueError):
        notes.append("CPU sampling unavailable.")
    missed = len(samples) - complete
    if missed:
        notes.append(f"Incomplete, exited or changed processes: {missed}.")
    if context is not None and notes:
        context.incomplete.add("CPU")
    lines = [f"Processes sampled across two intervals: {complete}. High CPU in both: {len(busy)}.",
             "Each interval is about half a second. 100% represents one logical CPU. "
             "Listed processes used at least 80% in both intervals."]
    for _, pid, values in sorted(busy, reverse=True)[:MAX_ROWS]:
        lines.append(f"PID {pid} - {values[0]:.0f}% then {values[1]:.0f}%")
    if len(busy) > MAX_ROWS:
        lines.append(f"Additional busy processes omitted: {len(busy)-MAX_ROWS}.")
    lines.extend(notes)
    lines.append("Brief sample of visible processes only. Games, builds and security scans can also use high CPU. "
                 "CPU activity alone cannot establish mining. PIDs can be reused after sampling.")
    return dict(name=NAME, status="INFO" if complete else "NOT CHECKED", detail="\n".join(lines))
