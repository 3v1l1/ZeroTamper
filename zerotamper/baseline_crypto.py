"""Ed25519 baseline signing and verification."""

import base64
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from .crypto_common import check_passphrase, protected_output
from .scanner import validate_baseline_data
from .trusted_exec import trusted_run


BASELINE_FORMAT = 'zerotamper-signed-baseline-v1'
BASELINE_MAX = 8 * 1024 * 1024
ED25519_SPKI = bytes.fromhex('302a300506032b6570032100')


def baseline_read(path, limit=BASELINE_MAX, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size > limit:
            raise ValueError('Choose a regular file within the supported size limit.')
        if private and (s.st_uid != os.getuid() or s.st_mode & 0o077):
            raise ValueError('Signing key must belong to you and have owner-only permissions (600).')
        data = f.read(limit + 1)
        if len(data) > limit: raise ValueError('Input exceeds size limit.')
        return data


def openssl_run(*args, data=None, pass_fds=()):
    tool = '/usr/bin/openssl'
    if not os.path.isfile(tool): raise RuntimeError('OpenSSL is not installed at /usr/bin/openssl.')
    p = trusted_run([tool, *map(str,args)], input=data if data is not None else b'',
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, start_new_session=True, pass_fds=pass_fds)
    if p.returncode: raise ValueError('OpenSSL operation failed. Check the key type, format or signature.')
    return p.stdout


def canonical_baseline(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def parse_baseline(raw):
    def unique(pairs):
        result = {}
        for k,v in pairs:
            if k in result: raise ValueError('Duplicate JSON field in baseline.')
            result[k] = v
        return result
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid JSON constant.')))


def public_fingerprint(pem):
    der = openssl_run('pkey','-pubin','-outform','DER',data=pem)
    if len(der)!=44 or not der.startswith(ED25519_SPKI):
        raise ValueError('Only Ed25519 signing keys are supported.')
    return hashlib.sha256(der).hexdigest()


def validate_snapshot(snapshot):
    if not isinstance(snapshot,dict) or not isinstance(snapshot.get('created'),str):
        raise ValueError('Invalid device snapshot.')
    validate_baseline_data(snapshot)
    extra=snapshot.get('persistence_v1')
    if extra is not None and (not isinstance(extra,dict) or not isinstance(extra.get('entries'),dict) or not isinstance(extra.get('notes'),list) or not all(isinstance(x,str) for x in extra['notes'])):
        raise ValueError('Invalid persistence inventory.')

    if 'persistence_v2' in snapshot:
        from zerotamper.persistence import validate_persistence_inventory
        validate_persistence_inventory(snapshot['persistence_v2'])

    if 'aide_reference_v1' in snapshot:
        from zerotamper.aide_reference import (
            validate_aide_baseline_record
        )
        validate_aide_baseline_record(
            snapshot['aide_reference_v1']
        )

    if 'protected_integrity_v1' in snapshot:
        from zerotamper.protected_integrity import validate_inventory
        validate_inventory(snapshot['protected_integrity_v1'])

    if 'protected_integrity_collected_at' in snapshot:
        from datetime import datetime

        stamp = snapshot['protected_integrity_collected_at']

        if (
            'protected_integrity_v1' not in snapshot
            or not isinstance(stamp, str)
            or len(stamp) > 64
            or datetime.fromisoformat(stamp).utcoffset() is None
        ):
            raise ValueError('Invalid integrity collection timestamp.')


@contextlib.contextmanager
def signing_memory_fd(data):
    with os.fdopen(
        os.memfd_create("zt-signing", os.MFD_CLOEXEC), "w+b"
    ) as f:
        f.write(data)
        f.flush()
        f.seek(0)
        yield f.fileno()


def generate_signing_keys(parent, password):
    secret = check_passphrase(password, encrypt=True) + b'\n'
    folder = Path(tempfile.mkdtemp(
        prefix='zerotamper-signing-', dir=parent
    ))

    try:
        private = openssl_run('genpkey', '-algorithm', 'ED25519')

        with signing_memory_fd(secret) as fd:
            encrypted = openssl_run(
                'pkcs8', '-topk8',
                '-v2', 'aes-256-cbc',
                '-v2prf', 'hmacWithSHA256',
                '-iter', '600000',
                '-passout', f'fd:{fd}',
                data=private, pass_fds=(fd,)
            )

        del private

        if not encrypted.startswith(
            b'-----BEGIN ENCRYPTED PRIVATE KEY-----'
        ):
            raise ValueError('Encrypted key generation failed.')

        with signing_memory_fd(secret) as fd:
            public = openssl_run(
                'pkey', '-pubout',
                '-passin', f'fd:{fd}',
                data=encrypted, pass_fds=(fd,)
            )

        fingerprint = public_fingerprint(public)

        for name, raw in [
            ('signing-private.pem', encrypted),
            ('signing-public.pem', public)
        ]:
            fd = os.open(
                folder/name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600
            )
            with os.fdopen(fd, 'wb') as out:
                out.write(raw)
                out.flush()
                os.fsync(out.fileno())

        return folder, fingerprint

    except Exception:
        shutil.rmtree(folder)
        raise



def migrate_signing_key(source, target, password):
    secret = check_passphrase(
        password, encrypt=True
    ) + b'\n'

    if os.path.lexists(target):
        raise FileExistsError('Destination already exists.')

    private = baseline_read(
        source, 65536, private=True
    )

    if not private.startswith(
        b'-----BEGIN PRIVATE KEY-----'
    ):
        raise ValueError(
            'Select an unencrypted legacy PKCS#8 private key.'
        )

    original_public = openssl_run(
        'pkey', '-pubout',
        '-passin', 'pass:',
        data=private
    )

    fingerprint = public_fingerprint(original_public)

    with signing_memory_fd(secret) as fd:
        encrypted = openssl_run(
            'pkcs8', '-topk8',
            '-v2', 'aes-256-cbc',
            '-v2prf', 'hmacWithSHA256',
            '-iter', '600000',
            '-passout', f'fd:{fd}',
            data=private,
            pass_fds=(fd,)
        )

    if not encrypted.startswith(
        b'-----BEGIN ENCRYPTED PRIVATE KEY-----'
    ):
        raise ValueError('Key encryption failed.')

    with signing_memory_fd(secret) as fd:
        recovered_public = openssl_run(
            'pkey', '-pubout',
            '-passin', f'fd:{fd}',
            data=encrypted,
            pass_fds=(fd,)
        )

    if recovered_public != original_public:
        raise ValueError(
            'Public key mismatch. Migration aborted.'
        )

    saved = protected_output(
        target, lambda out: out.write(encrypted)
    )

    return saved, fingerprint


def sign_baseline(snapshot, private_path, password):
    validate_snapshot(snapshot)
    private = baseline_read(private_path, 65536, private=True)

    if not private.startswith(
        b'-----BEGIN ENCRYPTED PRIVATE KEY-----'
    ):
        raise ValueError(
            'An encrypted PKCS#8 signing key is required. '
            'Legacy keys require migration.'
        )

    secret = check_passphrase(password) + b'\n'

    with signing_memory_fd(secret) as fd:
        public = openssl_run(
            'pkey', '-pubout',
            '-passin', f'fd:{fd}',
            data=private, pass_fds=(fd,)
        )

    fingerprint = public_fingerprint(public)

    body = {
        'format': BASELINE_FORMAT,
        'algorithm': 'Ed25519',
        'signer_sha256': fingerprint,
        'snapshot': snapshot
    }

    message = canonical_baseline(body)

    if len(message) > BASELINE_MAX//2:
        raise ValueError('Snapshot too large for signed baseline.')

    with signing_memory_fd(private) as key, \
         signing_memory_fd(message) as msg, \
         signing_memory_fd(secret) as fd:

        signature = openssl_run(
            'pkeyutl', '-sign', '-rawin',
            '-inkey', f'/proc/self/fd/{key}',
            '-passin', f'fd:{fd}',
            '-in', f'/proc/self/fd/{msg}',
            pass_fds=(key, msg, fd)
        )

    if len(signature) != 64:
        raise ValueError('Invalid Ed25519 signature length.')

    envelope = {
        **body,
        'signature': base64.b64encode(signature).decode('ascii')
    }

    return envelope, public



@contextlib.contextmanager
def _verification_fd(data):
    """Expose immutable, anonymous verification input to the OpenSSL child."""
    try:
        flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        seals = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                 fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        add_seals, get_seals = fcntl.F_ADD_SEALS, fcntl.F_GET_SEALS
        create = os.memfd_create
    except AttributeError as exc:
        raise RuntimeError("This Python build lacks Linux sealed memory file support.") from exc
    fd = create("zt-verify", flags)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if not n:
                raise OSError("Could not write verification input.")
            view = view[n:]
        fcntl.fcntl(fd, add_seals, seals)
        if fcntl.fcntl(fd, get_seals) & seals != seals:
            raise RuntimeError("Could not seal verification input.")
        # Compare the sealed content to the bytes held by this process.
        if os.fstat(fd).st_size != len(data) or os.pread(fd, len(data), 0) != data:
            raise ValueError("Verification input changed.")
        os.lseek(fd, 0, os.SEEK_SET)
        yield fd
    finally:
        os.close(fd)


def verify_baseline(raw, public):
    envelope=parse_baseline(raw)
    if not isinstance(envelope,dict) or set(envelope)!={'format','algorithm','signer_sha256','snapshot','signature'} or envelope.get('format')!=BASELINE_FORMAT or envelope.get('algorithm')!='Ed25519':
        raise ValueError('Unsupported baseline. Unsigned snapshots are not accepted.')
    fingerprint=public_fingerprint(public)
    if envelope['signer_sha256']!=fingerprint: raise ValueError('Signing key does not match the selected trusted public key.')
    sig=base64.b64decode(envelope['signature'],validate=True)
    if len(sig)!=64: raise ValueError('Invalid signature length.')
    body={k:v for k,v in envelope.items() if k!='signature'}
    with contextlib.ExitStack() as stack:
        key, msg, signature = (
            stack.enter_context(_verification_fd(blob))
            for blob in (public, canonical_baseline(body), sig)
        )
        try:
            openssl_run(
                'pkeyutl', '-verify', '-rawin', '-pubin',
                '-inkey', f'/proc/self/fd/{key}',
                '-in', f'/proc/self/fd/{msg}',
                '-sigfile', f'/proc/self/fd/{signature}',
                pass_fds=(key, msg, signature)
            )
        except ValueError as exc:
            raise ValueError('Signature verification failed. Baseline may have been modified.') from exc
    validate_snapshot(envelope['snapshot'])
    return envelope['snapshot'],fingerprint
