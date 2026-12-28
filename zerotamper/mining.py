"""Point-in-time mining indicators from local Linux procfs. No raw argv in reports."""
from collections import Counter
import os
import time
from pathlib import Path
from .mining_network import POOL_URL as URL, connection_note, identity, pool_ports

NAME = "Cryptocurrency mining indicators"
MINERS = frozenset(b"xmrig xmrig-proxy xmrig-amd xmrig-nvidia xmr-stak minerd cpuminer cpuminer-opt cgminer bfgminer ethminer teamredminer t-rex-miner lolminer nbminer gminer phoenixminer nanominer bzminer rigelminer".split())
MAX_PIDS = 8192
MAX_ARGV = 16384
MAX_ROWS = 12


def indicators(comm, exe, args):
    evidence = []
    if exe.lower() in MINERS:
        evidence.append("known miner executable name")
    elif comm.lower() in MINERS:
        evidence.append("known miner process name")
    # Prefer the executable observed through procfs. Startup records have argv only.
    program = os.path.basename(exe or comm or (args[0] if args else b"")).lower()
    # grep uses -a for text and -u for byte offsets. curl uses -a for append
    # and -u/--user for authentication. Keep independent mining evidence.
    ambiguous = ()
    if program in (b"grep", b"egrep", b"fgrep"):
        ambiguous = (b"-a", b"-u")
    elif program == b"curl":
        ambiguous = (b"-a", b"-u", b"--user")
    pool = False
    option = False
    for arg in args[1:]:
        key, sep, value = arg.lower().partition(b"=")
        if sep and key in (b"--url", b"--pool", b"--pool-url", b"--server", b"-o"):
            pool |= bool(URL.fullmatch(value))
        else:
            pool |= bool(URL.fullmatch(arg.lower()))
        option |= key not in ambiguous and key in (b"--algo", b"--coin", b"--donate-level", b"--rig-id",
                          b"--randomx-mode", b"--wallet", b"--worker", b"-a",
                          b"--user", b"--userpass", b"-u")
    if pool and option:
        evidence.append("Stratum URL with mining or account options")
    return evidence


def _read(path, size):
    with path.open("rb", buffering=0) as stream:
        return stream.read(size)


PARTIAL_PREFIX = "Partial process check. "


def process_label(row, default):
    """Clarify incomplete samples without changing status or coverage counts."""
    if (row.get("name") == NAME and row.get("status") == "NOT CHECKED"
            and str(row.get("detail", "")).startswith(PARTIAL_PREFIX)):
        return "Partial check"
    return default


def read_problem(field, exc):
    if isinstance(exc, PermissionError):
        return field + " access denied"
    if isinstance(exc, (FileNotFoundError, ProcessLookupError)):
        return field + " missing or process exited"
    return field + " read error"


def kernel_thread(folder, token):
    """Require an explicit kernel flag and matching process identity."""
    if token is None:
        return False
    try:
        data = _read(folder / "status", 16384)
    except OSError:
        return False
    if not data.endswith(b"\n") or len(data) >= 16384:
        return False
    fields = data.split(b"\n")
    pid = [v[4:].strip() for v in fields if v.startswith(b"Pid:")]
    flag = [v[8:].strip() for v in fields if v.startswith(b"Kthread:")]
    return (pid == [folder.name.encode("ascii")] and flag == [b"1"]
            and identity(folder) == token)


def mining_result(root=Path("/proc"), *, budget=2.0, context=None):
    deadline = time.monotonic() + budget
    checked = partial = hits = seen = 0
    reasons = Counter()
    unavailable = 0
    kernel = 0
    rows = []
    candidates = []
    limit = ""
    try:
        with os.scandir(root) as entries:
            for item in entries:
                if time.monotonic() >= deadline:
                    limit = "Time limit reached."
                    break
                if not item.name.isascii() or not item.name.isdecimal():
                    continue
                if seen >= MAX_PIDS:
                    limit = "Process limit reached."
                    break
                seen += 1
                folder = Path(item.path)
                token = identity(folder)
                gaps = set()
                try:
                    comm = _read(folder / "comm", 128).removesuffix(b"\n")
                except OSError as exc:
                    comm = b""
                    gaps.add(read_problem("Process name", exc))
                else:
                    if not comm:
                        gaps.add("Empty process name")
                try:
                    raw = _read(folder / "cmdline", MAX_ARGV + 1)
                except OSError as exc:
                    raw = b""
                    gaps.add(read_problem("Command line", exc))
                if not raw and not gaps and kernel_thread(folder, token):
                    kernel += 1
                    continue
                if len(raw) > MAX_ARGV:
                    gaps.add("Command line exceeded byte limit")
                elif raw and not raw.endswith(b"\0"):
                    gaps.add("Unterminated command line")
                # Only examine complete arguments. Never retain an argument in a finding.
                args = raw[:MAX_ARGV].split(b"\0")[:-1]
                try:
                    exe = os.path.basename(os.readlink(os.fsencode(folder / "exe"))).removesuffix(b" (deleted)")
                except OSError as exc:
                    exe = b""
                    gaps.add(read_problem("Executable link", exc))
                if not (comm or exe or args):
                    unavailable += 1
                    if not gaps:
                        gaps.add("No readable process fields")
                else:
                    checked += 1
                partial += int(bool(gaps))
                reasons.update(gaps)
                evidence = indicators(comm, exe, args)
                if evidence:
                    hits += 1
                    if len(rows) < MAX_ROWS:
                        if context is not None:
                            from .mining_cpu import sample
                            try:
                                start = sample(folder.parent, item.name)[0]
                                if token is not None and identity(folder) == token:
                                    context.starts[item.name] = start
                                else:
                                    context.incomplete.add("process identity")
                            except (OSError, ValueError):
                                context.incomplete.add("process identity")
                        candidates.append((folder, token, pool_ports(args)))
                        rows.append(f"PID {item.name} - " + ", ".join(evidence))
    except OSError:
        limit = "Process inventory unavailable or interrupted."
    status = "REVIEW" if hits else "NOT CHECKED" if limit or partial or not checked else "NO FINDING"
    prefix = PARTIAL_PREFIX if status == "NOT CHECKED" and checked else ""
    lines = [f"{prefix}Visible processes examined: {checked}. Matches: {hits}. Incomplete entries: {partial}.",
             f"Entries visited: {seen}. Complete: {seen-kernel-partial}. Partial: {partial-unavailable}. Unreadable: {unavailable}.",
             f"Confirmed kernel threads outside the process check: {kernel}."]
    if reasons:
        lines.append("Coverage gaps (one process may have several):")
        lines.extend(f"{key}: {reasons[key]}" for key in sorted(reasons))
    if prefix:
        lines.append("No match in the available data. Missing information prevents a complete verdict.")
    if context is not None:
        if partial or limit or not checked:
            context.incomplete.add("processes")
        if hits > len(rows):
            context.incomplete.add("additional candidates")
    if hits:
        network_deadline = time.monotonic() + 1.0
        for row, candidate in zip(rows, candidates):
            lines.append(row + ". " + connection_note(*candidate, network_deadline, context=context))
        lines.append("Only listed processes were checked for TCP activity. A connection or matching port cannot confirm a pool or mining protocol.")
        if hits > len(rows):
            lines.append(f"{hits-len(rows)} additional matches omitted.")
        lines.append("Check whether you authorized this activity. Names can be misleading. Confirm the process before taking action.")
    if limit:
        lines.append(limit)
    lines.append("One local sample of visible process names, executable names and command options. "
                 "Restricted, short-lived, disguised or browser-based miners can be missed. Pool settings in separate configuration files or bare host:port arguments may be missed. "
                 "See Process CPU activity and GPU activity for context. Only established TCP sockets visible in the process network namespace are considered.")
    return dict(name=NAME, status=status, detail="\n".join(lines))
