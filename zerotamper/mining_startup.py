"""Static checks for miner launch commands. No shell, expansion or baseline changes."""
from contextlib import ExitStack
import os
from pathlib import Path
import re
import shlex
import stat
import time

from .mining import MINERS, indicators
from .persistence import DIR_FLAGS, FILE_FLAGS, file_identity, open_directory

NAME = "Mining startup indicators"
MAX_FILE = 128 * 1024
MAX_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 2048
MAX_LINE = 4096
MAX_ROWS = 12
EXEC = re.compile(rb"Exec(?:Start(?:Pre|Post)?|Reload|Stop(?:Post)?)\s*=\s*(.*)")
SHELLS = {b"bash", b"sh", b"dash", b"zsh", b"ksh", b"fish"}
# name: (options taking a value, options that mean nothing is launched, operands before the command)
WRAPPERS = {
    b"env": ((b"-u", b"--unset", b"-C", b"--chdir"), (), 0),
    b"nohup": ((), (), 0),
    b"setsid": ((), (), 0),
    b"exec": ((b"-a",), (), 0),
    b"nice": ((b"-n", b"--adjustment"), (), 0),
    b"ionice": ((b"-c", b"--class", b"-n", b"--classdata"), (b"-p", b"--pid", b"-P", b"--pgid", b"-u", b"--uid"), 0),
    b"sudo": ((b"-u", b"-g", b"-h", b"-p", b"-C", b"-D", b"-R", b"-T", b"-r", b"-t", b"-U", b"--user", b"--group",
               b"--host", b"--prompt", b"--chdir", b"--chroot", b"--role", b"--type"),
              (b"-l", b"--list", b"-e", b"--edit", b"-v", b"--validate", b"-V", b"--version", b"-K"), 0),
    b"command": ((), (b"-v", b"-V"), 0),
    b"timeout": ((b"-s", b"--signal", b"-k", b"--kill-after"), (), 1),
}
KEYWORDS = {b"do", b"then", b"else", b"elif", b"if", b"while", b"until", b"!", b"{"}
ASSIGNMENT = re.compile(rb"^[a-zA-Z_][a-zA-Z0-9_]*=")


def _program_index(args):
    """Index of the word a shell segment would launch, or None."""
    j = 0
    while j < len(args) and args[j] in KEYWORDS:
        j += 1
    while j < len(args):
        word = args[j]
        if ASSIGNMENT.match(word) or word.startswith(b"-"):
            j += 1
            continue
        spec = WRAPPERS.get(word.rsplit(b"/", 1)[-1].lower())
        if spec is None:
            return j
        takes_value, lookup, operands = spec
        j += 1
        while j < len(args):
            word = args[j]
            if word == b"--":
                j += 1
                break
            if ASSIGNMENT.match(word):
                j += 1
                continue
            if not word.startswith(b"-") or word == b"-":
                break
            j += 1
            if word.startswith(b"--"):
                option, attached, _ = word.partition(b"=")
                if option in lookup:
                    return None
                if option in takes_value and not attached:
                    j += 1
                continue
            for position in range(1, len(word)):
                option = b"-" + word[position:position + 1]
                if option in lookup:
                    return None
                if option in takes_value:
                    if position == len(word) - 1:
                        j += 1
                    break
        j += operands
    return None


def command_evidence(line, depth=0):
    if depth > 2 or len(line) > MAX_LINE:
        return None
    lexer = shlex.shlex(line.decode("latin1"), posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    tokens = []
    try:
        for token in lexer:
            tokens.append(token.encode("latin1"))
    except ValueError:
        return None
    start = 0
    for i, token in enumerate(tokens + [b";"]):
        if token.strip(b";&|"):
            continue
        args = tokens[start:i]
        start = i + 1
        j = _program_index(args)
        if j is None:
            continue
        name = args[j].rsplit(b"/",1)[-1].lower()
        if name in MINERS:
            return "miner command"
        if name in SHELLS and len(args) > j+2 and re.fullmatch(rb"-[a-z]*c",args[j+1]):
            result = command_evidence(args[j+2], depth+1)
            if result:
                return result
        if name not in (b"echo",b"printf",b"logger",b"grep",b"cat",b"test",b"man") and indicators(b"", b"", args[j:]):
            return "Stratum URL with mining or account options"
    return None


def _tokenizes(line):
    lexer = shlex.shlex(line.decode("latin1"), posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    try:
        for _ in lexer:
            pass
    except ValueError:
        return False
    return True


def inspect_text(data, kind):
    skipped = False
    if b"\0" in data:
        return None, True
    data = data.replace(b"\\\r\n",b" ").replace(b"\\\n",b" ")
    for number, raw in enumerate(data.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith((b"#",b";")):
            continue
        if kind == "unit":
            match = EXEC.fullmatch(line)
            if not match:
                continue
            line = match[1].lstrip(b"-+!:@|")
        elif kind == "desktop":
            m = re.fullmatch(rb"Exec\s*=\s*(.*)",line)
            if not m:
                continue
            line = m[1]
        elif kind == "anacron":
            if re.match(rb"^[A-Za-z_][A-Za-z_0-9]*\s*=",line):
                continue
            parts = line.split(None, 3)
            if len(parts) <= 3:
                skipped = True
                continue
            line = parts[3]
        elif kind in ("cron","usercron"):
            if re.match(rb"^[A-Za-z_][A-Za-z_0-9]*\s*=",line):
                continue
            count = (1 if line.startswith(b"@") else 5) + int(kind == "cron")
            parts = line.split(None, count)
            if len(parts) <= count:
                skipped = True
                continue
            line = parts[count]
        if len(line) > MAX_LINE:
            skipped = True
            continue
        low = line.lower()
        if b"stratum" not in low and not any(name in low for name in MINERS):
            continue
        reason = command_evidence(line)
        if reason:
            return (number, reason), skipped
        if not _tokenizes(line):
            skipped = True
    return None, skipped


def locations(home):
    for base in (home/".config/systemd/user", home/".local/share/systemd/user",
                 Path("/etc/systemd/system"), Path("/etc/systemd/user"),
                 Path("/usr/local/lib/systemd/system"), Path("/usr/local/lib/systemd/user"),
                 home/".config/systemd/user.control", Path("/etc/systemd/system.control"),
                 Path("/etc/systemd/user.control")):
        yield base,"unit",None
    for base in (home/".config/autostart",Path("/etc/xdg/autostart")):
        yield base,"desktop",None
    for name in (".bashrc",".profile",".bash_profile",".zshrc",".zprofile",".zshenv",".xinitrc",
                 ".bash_login",".zlogin",".xprofile",".xsession"):
        yield home,"shell",name
    yield home/".config/fish","shell","config.fish"
    yield home/".ssh","shell","rc"
    yield home/".config/plasma-workspace/env","shell",None
    for name in ("bash.bashrc","bashrc","zshenv"):
        yield Path("/etc"),"shell",name
    for name in ("zshenv","zshrc"):
        yield Path("/etc/zsh"),"shell",name
    yield Path("/etc/rc.d"),"shell","rc.local"
    yield Path("/etc"),"anacron","anacrontab"
    for root in ("/etc/init.d","/etc/X11/Xsession.d"):
        yield Path(root),"shell",None
    yield Path("/etc"),"cron","crontab"
    yield Path("/etc"),"shell","rc.local"
    yield Path("/etc"),"shell","profile"
    yield Path("/etc/cron.d"),"cron",None
    for name in ("profile.d","cron.hourly","cron.daily","cron.weekly","cron.monthly"):
        yield Path("/etc")/name,"shell",None
    for root in ("/var/spool/cron","/var/spool/cron/crontabs","/var/spool/cron/tabs"):
        yield Path(root),"usercron",None


# Only direct service links in administrator-controlled systemd trees.
UNIT_ROOTS = {Path(prefix)/scope: scope
              for prefix in ("/etc/systemd", "/usr/local/lib/systemd", "/usr/lib/systemd", "/lib/systemd")
              for scope in ("system", "user")}
DEPENDENCIES = (".wants", ".requires")


def _owned(info):
    return info.st_uid == 0


def _trusted(info):
    return _owned(info) and not info.st_mode & 0o022


def _unit_directory(path, stack):
    fd = os.open("/", DIR_FLAGS)
    stack.callback(os.close, fd)
    if not _trusted(os.fstat(fd)):
        raise PermissionError
    for part in path.parts[1:]:
        fd = os.open(part, DIR_FLAGS, dir_fd=fd)
        stack.callback(os.close, fd)
        if not _trusted(os.fstat(fd)):
            raise PermissionError
    return fd


def _linked_service(fd, base, name, link, stack):
    root = base.parent if base.name.endswith(DEPENDENCIES) else base
    scope = UNIT_ROOTS.get(root)
    if not scope or not _owned(link) or not name.endswith(".service"):
        raise PermissionError
    source = _unit_directory(base, stack)
    if not os.path.samestat(os.fstat(source), os.fstat(fd)):
        raise PermissionError
    raw = os.readlink(name, dir_fd=fd)
    # Support same-directory aliases and ../foo.service from dependency
    # directories. Do not normalize arbitrary paths through symlinks.
    if raw.endswith("/") or not raw.endswith(".service"):
        raise PermissionError
    dest = Path(raw)
    if not dest.is_absolute():
        if len(dest.parts) == 1:
            dest = base / dest
        elif base != root and dest.parts[:-1] == ("..",):
            dest = root / dest.name
        else:
            raise PermissionError
    if UNIT_ROOTS.get(dest.parent) != scope:
        raise PermissionError
    parent = _unit_directory(dest.parent, stack)
    target = os.stat(dest.name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(target.st_mode) or not _trusted(target):
        raise PermissionError
    return parent, dest.name, target


class Limit(Exception):
    pass


def startup_result(sources=None, *, budget=2.0, context=None):
    end = time.monotonic()+budget
    entries = checked = missed = size = hits = links = resolved = 0
    rows = []
    limited = False
    home = Path.home()

    def visit(fd, base, kind, name, drop=False, dependency=False):
        nonlocal entries, checked, missed, size, hits, links, resolved
        entries += 1
        if entries > MAX_ENTRIES or time.monotonic() >= end or size >= MAX_BYTES:
            raise Limit
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if kind == "unit" and not drop and not dependency and name.endswith((".service.d", *DEPENDENCIES)):
            if stat.S_ISLNK(info.st_mode):
                links += 1
                return
            if not stat.S_ISDIR(info.st_mode):
                missed += 1
                return
            child = os.open(name, DIR_FLAGS, dir_fd=fd)
            try:
                if not os.path.samestat(info, os.fstat(child)):
                    missed += 1
                    return
                walk(child, base/name, kind, name.endswith(".service.d"), name.endswith(DEPENDENCIES))
            finally:
                os.close(child)
            return
        if kind == "unit" and not name.endswith(".conf" if drop else ".service"):
            return
        if kind == "desktop" and not name.endswith(".desktop"):
            return
        linked = stat.S_ISLNK(info.st_mode)
        with ExitStack() as stack:
            parent, leaf, target = fd, name, info
            if linked:
                if kind != "unit" or drop:
                    links += 1
                    return
                try:
                    parent, leaf, target = _linked_service(fd, base, name, info, stack)
                except OSError:
                    links += 1
                    return
            if not stat.S_ISREG(target.st_mode):
                if not stat.S_ISDIR(target.st_mode) or kind == "unit":
                    missed += 1
                return
            handle = os.open(leaf, FILE_FLAGS, dir_fd=parent)
            stack.callback(os.close, handle)
            expected = file_identity(target)
            if file_identity(os.fstat(handle)) != expected:
                missed += 1
                return
            data = os.read(handle, min(MAX_FILE, MAX_BYTES-size))
            size += len(data)
            changed = file_identity(os.fstat(handle)) != expected
            if linked:
                try:
                    changed |= file_identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) != file_identity(info)
                    changed |= file_identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) != expected
                except OSError:
                    changed = True
                resolved += 1
        truncated = len(data) != target.st_size
        if truncated:
            data = data.rpartition(b"\n")[0]
        match, skipped = inspect_text(data,kind)
        checked += 1
        missed += int(skipped or changed or truncated)
        if match:
            hits += 1
            if len(rows) < MAX_ROWS:
                path = base/name
                label = "~/" + str(path.relative_to(home)) if path.is_relative_to(home) else str(path)
                safe = re.sub(r"[^a-zA-Z0-9._/@+~-]", "?", label)[:180]
                rows.append(f"{safe} (logical line {match[0]}) - {match[1]}")

    def walk(fd, base, kind, drop=False, dependency=False):
        nonlocal missed
        with os.scandir(fd) as stream:
            for item in stream:
                try:
                    visit(fd,base,kind,item.name,drop,dependency)
                except OSError:
                    missed += 1
    try:
        for base,kind,single in locations(home) if sources is None else sources:
            if time.monotonic() >= end:
                raise Limit
            if not base.is_absolute() or ".." in base.parts or (single is not None and ("/" in single or single in ("",".",".."))):
                missed += 1
                continue
            try:
                fd = open_directory(base)
                try:
                    if single is None:
                        walk(fd,base,kind)
                    else:
                        try:
                            visit(fd,base,kind,single)
                        except FileNotFoundError:
                            # A missing optional source is normal, a broken read is not.
                            if kind == "unit":
                                missed += 1
                finally:
                    os.close(fd)
            except FileNotFoundError:
                continue
            except OSError:
                missed += 1
    except Limit:
        limited = True
    if context is not None and (limited or missed or links or not checked):
        context.incomplete.add("startup")
    status = "REVIEW" if hits else "NOT CHECKED" if limited or missed or links or not checked else "NO FINDING"
    lines = [f"Files examined: {checked}. Matches: {hits}. Incomplete items: {missed}. Skipped links: {links}. Linked services examined: {resolved}.", *rows]
    if limited:
        lines.append("Startup check stopped at a resource limit.")
    if hits > len(rows):
        lines.append(f"Additional matches omitted: {hits-len(rows)}.")
    if hits:
        lines.append("Check authorization and whether the entry is enabled. A saved command does not prove execution.")
    lines.append("Selected systemd services and drop-ins, cron entries, desktop autostart and shell files. "
                 "Static patterns only. Your personal crontab (crontab -l) is read only if its spool file is accessible. Only direct root-owned service links within trusted unit trees are inspected. Indirect launches, encoded commands and other users' home directories can be missed.")
    return dict(name=NAME,status=status,detail="\n".join(lines))
