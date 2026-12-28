"""Read-only TCP context for previously identified process candidates."""
import os
import re
import time

TCP_SCHEME = rb"(?:stratum(?:\+(?:tcp|ssl|tls))?|stratum2\+tcp)://"
TCP_PREFIX = re.compile(TCP_SCHEME, re.I)
# UDP indicators are useful for command inspection only.
POOL_URL = re.compile(rb"(?:" + TCP_SCHEME + rb"|stratum\+udp://)\S+", re.I)

MAX_FDS = 2048
MAX_LINES = 8192
SOCKET = re.compile(r"socket:\[([0-9]{1,20})\]")


def pool_ports(args):
    ports = set()
    for arg in args[1:]:
        key, sep, value = arg.partition(b"=")
        if sep and key.lower() in (b"--url", b"--pool", b"--pool-url", b"--server", b"-o"):
            arg = value
        if not TCP_PREFIX.match(arg):
            continue
        authority = re.split(rb"[/?#]", arg.split(b"://", 1)[1], maxsplit=1)[0]
        host = authority.rsplit(b"@", 1)[-1]
        match = re.fullmatch(rb"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+):([0-9]{1,5})", host)
        if match and 0 < int(match[1]) <= 65535:
            ports.add(int(match[1]))
    return ports


def identity(folder):
    try:
        info = folder.stat()
        return info.st_dev, info.st_ino
    except OSError:
        return None


def sockets(folder, deadline):
    found = set()
    partial = False
    with os.scandir(folder / "fd") as entries:
        for n, entry in enumerate(entries):
            if n >= MAX_FDS or time.monotonic() >= deadline:
                return found, True
            try:
                match = SOCKET.fullmatch(os.readlink(entry.path))
            except OSError:
                partial = True
                continue
            if match:
                found.add(int(match[1]))
    return found, partial


def table(path, owned, deadline, connected):
    width = 32 if path.name == "tcp6" else 8
    with path.open("rb") as stream:
        header = stream.readline(512).split()
        if len(header) < 4 or header[3] != b"st" or b"inode" not in header:
            return False
        for _ in range(MAX_LINES):
            if time.monotonic() >= deadline:
                return False
            raw = stream.readline(1024)
            if not raw:
                return True
            parts = raw.split()
            if not raw.endswith(b"\n") or len(parts) < 10 or not parts[9].isdigit():
                return False
            if not re.fullmatch(rb"[A-Fa-f0-9]{2}", parts[3]):
                return False
            inode = int(parts[9])
            if parts[3] != b"01" or not inode or inode not in owned:
                continue
            addr, _, port = parts[2].partition(b":")
            if len(addr) != width or not re.fullmatch(rb"[A-Fa-f0-9]+", addr) or not re.fullmatch(rb"[A-Fa-f0-9]{4}", port):
                return False
            connected[inode] = int(port, 16)
    return False


def connection_note(folder, token, ports, deadline, *, context=None):
    if context is not None:
        context.incomplete.add("TCP " + folder.name)
    unavailable = "TCP check unavailable or process changed."
    if token is None or time.monotonic() >= deadline or identity(folder) != token:
        return unavailable
    try:
        owned, partial = sockets(folder, deadline)
        connected = {}
        if owned:
            for name in ("tcp", "tcp6"):
                if time.monotonic() >= deadline:
                    partial = True
                    break
                try:
                    if not table(folder / "net" / name, owned, deadline, connected):
                        partial = True
                except OSError:
                    partial = True
            # Drop sockets that were closed or transferred during table reads.
            still, missed = sockets(folder, deadline)
            partial |= missed or bool(connected.keys() - still)
            connected = {i:p for i,p in connected.items() if i in still}
        if identity(folder) != token:
            return unavailable
    except (OSError, ValueError):
        return unavailable
    if context is not None:
        if not partial:
            context.incomplete.discard("TCP " + folder.name)
        if connected:
            context.tcp.add(folder.name)
            if ports.intersection(connected.values()):
                context.port.add(folder.name)
    if not connected:
        return "TCP check incomplete." if partial else "No established TCP connection observed."
    detail = f"Established TCP connections: {len(connected)}."
    if ports.intersection(connected.values()):
        detail += " A remote port matches a configured Stratum port."
    if partial:
        detail += " TCP check incomplete."
    return detail
