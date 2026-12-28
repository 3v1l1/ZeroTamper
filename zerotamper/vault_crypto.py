"""Age encryption, protected identities and checksums."""

import contextlib
import hashlib
import hmac
import os
import pty
import re
import select
import signal
import stat
import subprocess
import termios
import time
from pathlib import Path

from .vault_control import checkpoint, managed, transfer_timeout
from .crypto_common import check_passphrase, protected_output
from .archive import folder_manifest, restore_folder as _restore_folder
from .baseline_crypto import baseline_read, signing_memory_fd
from .trusted_exec import (
    require_executable,
    trusted_argv,
    trusted_run,
    trusted_popen,
)


def _run_tool(args, *, timeout, **kwargs):
    """Keep the trusted launcher and poll cancellable jobs without blocking Qt."""
    if not managed():
        return trusted_run(args, timeout=timeout, **kwargs)
    checkpoint()
    payload = kwargs.pop('input', None)
    if payload is not None:
        # A timed communicate retry may leave partially written stdin blocked.
        # Supply finite byte inputs through an anonymous file instead.
        with signing_memory_fd(payload) as fd:
            return _run_tool(args, timeout=timeout, stdin=fd, **kwargs)
    if kwargs.pop('capture_output', False):
        kwargs['stdout'] = kwargs['stderr'] = subprocess.PIPE
    kwargs['start_new_session'] = True
    deadline = time.monotonic() + timeout
    with trusted_popen(args, **kwargs) as child:
        try:
            while True:
                checkpoint()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(args, timeout)
                try:
                    stdout, stderr = child.communicate(timeout=min(.15, remaining))
                except subprocess.TimeoutExpired:
                    continue
                checkpoint()
                return subprocess.CompletedProcess(args, child.returncode, stdout, stderr)
        finally:
            if child.returncode is None:
                _stop_archive(child)


def age_command(name):
    return require_executable(name)


def recipient_value(value):
    value = value.strip()
    if not re.fullmatch(r'(?:age1[023456789acdefghjklmnpqrstuvwxyz]{58}|age1pq1[023456789acdefghjklmnpqrstuvwxyz]{1,4096})', value):
        raise ValueError('Enter a native age public key (age1… or age1pq1…).')
    return value


@contextlib.contextmanager
def _regular_input(path):
    """Reject final-component links and verify the opened inode before any read."""
    p = Path(path)
    expected = p.lstat()
    if not stat.S_ISREG(expected.st_mode):
        raise ValueError('Choose a regular file, not a link or special file.')
    fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        actual = os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(actual, expected):
            raise ValueError('Input changed while opening. Select the file again.')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


def _validate_native(stream):
    info = os.fstat(stream.fileno())
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Identity must belong to you with owner-only permissions (chmod 600).')
    data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError('Choose a small, regular native age identity file.')
    lines = [s.strip() for s in data.decode('ascii').splitlines() if s.strip() and not s.lstrip().startswith('#')]
    if not lines or not all(re.fullmatch(r'AGE-SECRET-KEY-(?:PQ-)?1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}', s) for s in lines):
        raise ValueError('Only unencrypted native age identity files are supported in this build.')
    stream.seek(0)


def native_identity(path):
    with _regular_input(path) as stream:
        _validate_native(stream)
    return str(Path(path).absolute())


def age_output(args, target, *, source=None, payload=None):
    """Write a private temporary output; publish only after success, never overwrite."""
    dest = Path(target).absolute()
    if os.path.lexists(dest):
        raise FileExistsError('Destination already exists. Choose a new filename.')
    if source is not None and not Path(source).is_file():
        raise ValueError('Choose a regular input file.')

    def produce(out):
        kwargs = dict(stdout=out, stderr=subprocess.PIPE, timeout=300, start_new_session=True)
        if payload is not None:
            kwargs['timeout'] = transfer_timeout(len(payload), 300)
            proc = _run_tool(args, input=payload, **kwargs)
        elif source is not None:
            # Open read-only; age receives the file on stdin, not as an option.
            with _regular_input(source) as inp:
                kwargs['timeout'] = transfer_timeout(os.fstat(inp.fileno()).st_size, 300)
                proc = _run_tool(args, stdin=inp, **kwargs)
        else:
            proc = _run_tool(args, stdin=subprocess.DEVNULL, **kwargs)
        if proc.returncode:
            # Do not expose stderr from crypto tools (it can include sensitive paths).
            raise RuntimeError(f'{Path(args[0]).name} failed (exit {proc.returncode}). Check the input, key and available disk space.')

    return protected_output(dest, produce)


def age_public(identity):
    with _regular_input(identity) as stream:
        _validate_native(stream)
        fd = stream.fileno()
        result = _run_tool([age_command('age-keygen'), '-y', f'/proc/self/fd/{fd}'],
                             pass_fds=(fd,), stdin=subprocess.DEVNULL, capture_output=True,
                             timeout=15, start_new_session=True)
    if result.returncode:
        raise RuntimeError('Could not derive public key from identity.')
    return recipient_value(result.stdout.decode('ascii'))


def bounded_age_argv(args, output_limit=None):
    args = trusted_argv(args)

    if output_limit is None:
        return args

    if type(output_limit) is not int or output_limit <= 0:
        raise ValueError('Invalid decryption output limit.')

    return [
        require_executable('prlimit'),
        f'--fsize={output_limit}:{output_limit}',
        '--',
        *args,
    ]


def run_age_password(args, inp, out, password, encrypt,
                     timeout=600, output_limit=None):
    args = bounded_age_argv(args, output_limit)
    """Give age a private controlling TTY without putting secrets in argv/env/logs."""
    secret = check_passphrase(password, encrypt)
    checkpoint()
    master, slave = pty.openpty()
    proc = None
    # A fresh Python process acquires its own controlling terminal before exec.
    # Avoid preexec_fn, which is unsafe in a multithreaded Qt application.
    boot = ('import os,sys,fcntl,termios; '
            'fd=int(sys.argv[1]); fcntl.ioctl(fd,termios.TIOCSCTTY,0); '
            'os.close(fd); os.execv(sys.argv[2],sys.argv[2:])')
    try:
        proc = trusted_popen([require_executable("python3"), "-I", "-S", '-c', boot, str(slave), *args],
                                stdin=inp, stdout=out, stderr=slave,
                                pass_fds=(slave,), start_new_session=True)
        os.close(slave); slave = None
        expected = [rb'Enter passphrase[^\r\n]*:']
        if encrypt: expected.append(rb'Confirm passphrase:')
        sent = 0; pending = b''; deadline = time.monotonic() + timeout
        while proc.poll() is None:
            checkpoint()
            if time.monotonic() >= deadline:
                raise TimeoutError('age passphrase operation timed out.')
            if sent < len(expected):
                match = re.search(expected[sent], pending)
                if match and not (termios.tcgetattr(master)[3] & termios.ECHO):
                    # Send only after the prompt has disabled terminal echo.
                    os.write(master, secret + b'\n')
                    pending = pending[match.end():]; sent += 1
            readable, _, _ = select.select([master], [], [], 0.05)
            if readable:
                try: chunk = os.read(master, 4096)
                except OSError: chunk = b''
                if chunk: pending = (pending + chunk)[-8192:]
                else: time.sleep(0.02)
        if proc.returncode != 0 or sent != len(expected):
            raise RuntimeError('age passphrase operation failed. Check the passphrase, file format and disk space.')
    finally:
        if proc is not None and proc.poll() is None:
            _stop_archive(proc)
        if slave is not None: os.close(slave)
        os.close(master)


def ensure_regular(path):
    p = Path(path)
    if not p.is_file(): raise ValueError('Choose a regular file.')
    return p


def folder_paths(folder, target):
    if Path(folder).is_symlink():
        raise ValueError(f'Choose a real folder instead of a symbolic link: {ascii(str(folder))}')
    base = Path(folder).resolve(strict=True)
    if not base.is_dir() or base == base.parent:
        raise ValueError('Choose a non-root directory.')
    dest = Path(target).absolute()
    if dest.resolve().is_relative_to(base):
        raise ValueError('Save the encrypted archive outside the selected folder.')
    return base, dest


def _finish_archive(proc, timeout=15):
    # Keep the leader unreaped on failure until the compressor group is stopped.
    deadline = time.monotonic() + timeout
    while True:
        checkpoint()
        state = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if state is not None:
            if state.si_code != os.CLD_EXITED or state.si_status:
                raise RuntimeError('Folder archive failed or changed during reading. No output published.')
            proc.wait()
            return
        if time.monotonic() >= deadline:
            raise TimeoutError('Folder archive did not finish in time.')
        time.sleep(.025)


def _stop_archive(proc):
    if proc.returncode is not None:
        return
    try:
        private = (proc.pid > 1 and proc.pid != os.getpgrp()
                   and os.getpgid(proc.pid) == proc.pid and os.getsid(proc.pid) == proc.pid)
    except ProcessLookupError:
        private = False
    if private:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            time.sleep(.25)
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        proc.kill()
    proc.wait()


def vault_crypt(
    args, target, *, source=None, payload=None, folder=None,
    password=None, encrypt=True, output_limit=None
):
    if sum(x is not None for x in (source,payload,folder)) != 1:
        raise ValueError('Select exactly one source.')
    if folder is not None:
        folder, target = folder_paths(folder, target)
        if os.path.lexists(target):
            raise FileExistsError('Destination already exists. Choose a new filename.')
        initial = folder_manifest(folder)
    if source is not None: source = ensure_regular(source)
    if output_limit is not None and (
        type(output_limit) is not int
        or output_limit <= 0
        or encrypt
    ):
        raise ValueError('Invalid decryption output limit.')

    limit_kwargs = (
        {'output_limit': output_limit}
        if output_limit is not None else {}
    )

    def produce(out):
        with contextlib.ExitStack() as stack:
            archive = None
            try:
                if folder is not None:
                    archive = trusted_popen([age_command('tar'), '--format=gnu', '--blocking-factor=20', '-czf', '-', '-C', str(folder.parent), '--', folder.name],
                                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
                    inp = stack.enter_context(archive.stdout)
                elif payload is not None:
                    # Linux anonymous memory-backed file; no named plaintext file.
                    fd = os.memfd_create('zerotamper-report', os.MFD_CLOEXEC)
                    inp = stack.enter_context(os.fdopen(fd,'w+b')); inp.write(payload); inp.seek(0)
                else: inp = stack.enter_context(_regular_input(source))
                # The manifest records st_size at index 4. A tar pipe has no useful size.
                size = (sum(entry[4] for entry in initial.values()) if folder is not None
                        else os.fstat(inp.fileno()).st_size)
                timeout = transfer_timeout(size)
                checkpoint()
                if (
                    password is not None
                    and not encrypt
                    and len(args) == 4
                    and list(args[1:3]) == ['-d', '-i']
                ):
                    decrypt_with_protected_identity(
                        args, inp, out, password,
                        **limit_kwargs
                    )
                elif password is not None:
                    run_age_password(
                        args, inp, out, password, encrypt, timeout=timeout,
                        **limit_kwargs
                    )
                else:
                    result = _run_tool(
                        bounded_age_argv(args, output_limit),
                        stdin=inp, stdout=out,
                        stderr=subprocess.DEVNULL,
                        timeout=timeout, start_new_session=True
                    )
                    if result.returncode: raise RuntimeError('age failed. Check the input, key and available disk space.')
                if (
                    output_limit is not None
                    and os.fstat(out.fileno()).st_size > output_limit
                ):
                    raise ValueError('Decryption output limit exceeded.')

                if archive is not None:
                    _finish_archive(archive)
                if folder is not None and folder_manifest(folder) != initial:
                    raise RuntimeError('Folder changed during encryption. No output published.')
            finally:
                if archive is not None:
                    _stop_archive(archive)
    return protected_output(target, produce)


def checksum_file(path, expected=''):
    expected = expected.strip().lower()
    if expected and not re.fullmatch(r'[0-9a-f]{64}',expected):
        raise ValueError('Expected SHA-256 must be exactly 64 hexadecimal characters.')
    p = ensure_regular(path)
    digest = hashlib.sha256()
    with _regular_input(p) as inp:
        before = os.fstat(inp.fileno())
        for chunk in iter(lambda: inp.read(1024*1024), b''):
            checkpoint()
            digest.update(chunk)
        checkpoint()
        after = os.fstat(inp.fileno())
    if (before.st_size,before.st_mtime_ns,before.st_ctime_ns) != (after.st_size,after.st_mtime_ns,after.st_ctime_ns):
        raise RuntimeError('File changed during checksum calculation. Try again.')
    value = digest.hexdigest()
    return value, hmac.compare_digest(value,expected) if expected else None


def protected_age_identity(path):
    raw = baseline_read(path, 65536, private=True)

    if not raw.startswith(b'age-encryption.org/v1\n'):
        raise ValueError(
            'An encrypted age private identity is required. '
            'Legacy identities require migration.'
        )

    return raw


def generate_protected_age_identity(target, password, classic=False):
    check_passphrase(password, encrypt=True)

    if os.path.lexists(target):
        raise FileExistsError('Destination already exists.')

    keygen = age_command('age-keygen')

    help_result = _run_tool(
        [keygen, '--help'],
        capture_output=True, timeout=15
    )

    supports_pq = b'-pq' in (
        help_result.stdout + help_result.stderr
    )

    if not classic and not supports_pq:
        raise ValueError(
            'Post-quantum keys require a compatible age version.'
        )

    flags = (['-pq=false'] if classic else ['-pq']) if supports_pq else []

    result = _run_tool(
        [keygen, *flags],
        capture_output=True, timeout=30
    )

    if result.returncode:
        raise RuntimeError('Private identity generation failed.')

    private = result.stdout

    public_result = _run_tool(
        [keygen, '-y'],
        input=private,
        capture_output=True, timeout=30
    )

    if public_result.returncode:
        raise RuntimeError('Public key derivation failed.')

    public = recipient_value(
        public_result.stdout.decode('ascii')
    )

    if public.startswith('age1pq1') != (not classic):
        raise ValueError(
            'Unexpected key type. No identity was saved.'
        )

    saved = vault_crypt(
        [age_command('age'), '-p'],
        target,
        payload=private,
        password=password
    )

    return saved, public


def migrate_age_identity(source, target, password):
    check_passphrase(password, encrypt=True)

    if os.path.lexists(target):
        raise FileExistsError('Destination already exists.')

    private = baseline_read(source, 65536, private=True)

    lines = [
        line.strip()
        for line in private.decode('ascii').splitlines()
        if line.strip() and not line.lstrip().startswith('#')
    ]

    if len(lines) != 1 or not re.fullmatch(
        r'AGE-SECRET-KEY-(?:PQ-)?1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}',
        lines[0]
    ):
        raise ValueError(
            'Select a single unencrypted native age identity.'
        )

    result = _run_tool(
        [age_command('age-keygen'), '-y'],
        input=private,
        capture_output=True,
        timeout=30
    )

    if result.returncode:
        raise ValueError('Invalid legacy identity.')

    public = recipient_value(
        result.stdout.decode('ascii')
    )

    with (
        signing_memory_fd(private) as fd,
        os.fdopen(fd, 'rb', closefd=False) as inp,
        os.fdopen(
            os.memfd_create('zt-migration', os.MFD_CLOEXEC),
            'w+b'
        ) as encrypted,
        os.fdopen(
            os.memfd_create('zt-verify', os.MFD_CLOEXEC),
            'w+b'
        ) as verified
    ):
        run_age_password(
            [age_command('age'), '-p'],
            inp, encrypted, password, True,
            timeout=60
        )

        encrypted.seek(0)
        raw = encrypted.read(65537)

        if len(raw) > 65536 or not raw.startswith(
            b'age-encryption.org/v1\n'
        ):
            raise ValueError('Invalid encrypted identity output.')

        encrypted.seek(0)

        run_age_password(
            [age_command('age'), '-d'],
            encrypted, verified, password, False,
            timeout=60
        )

        verified.seek(0)

        if verified.read(65537) != private:
            raise ValueError(
                'Identity verification failed. Migration aborted.'
            )

    saved = protected_output(
        target, lambda out: out.write(raw)
    )

    return saved, public


@contextlib.contextmanager
def unlocked_age_identity(path, password):
    check_passphrase(password)

    encrypted = protected_age_identity(path)

    with (
        signing_memory_fd(encrypted) as fd,
        os.fdopen(fd, 'rb', closefd=False) as inp,
        os.fdopen(
            os.memfd_create(
                'zt-native-identity', os.MFD_CLOEXEC
            ),
            'w+b'
        ) as unlocked
    ):
        os.fchmod(unlocked.fileno(), 0o600)

        run_age_password(
            [age_command('age'), '-d'],
            inp, unlocked, password, False,
            timeout=60
        )

        unlocked.seek(0)
        private = unlocked.read(65537)

        if len(private) > 65536:
            raise ValueError('Private identity exceeds size limit.')

        lines = [
            line.strip()
            for line in private.decode('ascii').splitlines()
            if line.strip() and not line.lstrip().startswith('#')
        ]

        if len(lines) != 1 or not re.fullmatch(
            r'AGE-SECRET-KEY-(?:PQ-)?1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}',
            lines[0]
        ):
            raise ValueError(
                'Only a single native age identity is supported.'
            )

        del private, lines
        unlocked.seek(0)

        yield unlocked


def decrypt_with_protected_identity(
    args, inp, out, password, output_limit=None
):
    with unlocked_age_identity(args[3], password) as identity:
        fd = identity.fileno()

        result = _run_tool(
            bounded_age_argv([
                age_command('age'),
                '-d', '-i', f'/proc/self/fd/{fd}'
            ], output_limit),
            stdin=inp,
            stdout=out,
            stderr=subprocess.DEVNULL,
            pass_fds=(fd,),
            timeout=transfer_timeout(os.fstat(inp.fileno()).st_size),
            start_new_session=True
        )

        if result.returncode:
            raise RuntimeError(
                'Decryption failed. Check the private identity '
                'and encrypted file.'
            )


def protected_age_public(path, password):
    with unlocked_age_identity(path, password) as unlocked:
        result = _run_tool(
            [age_command('age-keygen'), '-y'],
            stdin=unlocked,
            capture_output=True,
            timeout=30
        )

        if result.returncode:
            raise ValueError('Invalid private identity.')

        return recipient_value(
            result.stdout.decode('ascii')
        )


def restore_folder(args, target, *, source, password=None):
    """Restore using the application's authenticated decryption adapter."""
    return _restore_folder(
        args, target,
        source=source,
        password=password,
        vault_crypt=vault_crypt,
    )
