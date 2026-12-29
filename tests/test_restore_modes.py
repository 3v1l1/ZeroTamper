import io
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest

from zerotamper.archive import extract_private_folder


class RestorePermissions(unittest.TestCase):
    def test_implicit_and_late_directories(self):
        for mask in (0, 0o022, 0o077, 0o277, 0o777):
            with self.subTest(mask=mask), tempfile.TemporaryDirectory() as tmp:
                workspace = Path(tmp)
                archive = workspace / "input.tar.gz"
                with tarfile.open(archive, "w:gz") as tar:
                    member = tarfile.TarInfo("root/implicit/late/file")
                    member.size = 1
                    tar.addfile(member, io.BytesIO(b"x"))
                    for name in ("root/implicit/late", "root/other/empty", "root"):
                        member = tarfile.TarInfo(name)
                        member.type = tarfile.DIRTYPE
                        member.mode = 0o777
                        tar.addfile(member)
                previous = os.umask(mask)
                try:
                    root = extract_private_folder(archive, workspace)
                finally:
                    os.umask(previous)
                self.assertEqual((root / "implicit/late/file").read_bytes(), b"x")
                for path in [root, *root.rglob("*")]:
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode),
                                     0o700 if path.is_dir() else 0o600, path)

    def test_private_restore_including_staging(self):
        from zerotamper.archive import restore_folder
        from zerotamper.crypto_common import protected_output

        def produce(out):
            with tarfile.open(fileobj=out, mode="w:gz") as tar:
                folder = tarfile.TarInfo("root")
                folder.type = tarfile.DIRTYPE
                tar.addfile(folder)
                entry = tarfile.TarInfo("root/nested/data")
                entry.size = 1
                tar.addfile(entry, io.BytesIO(b"x"))

        def decrypt(args, archive, **kwargs):
            protected_output(archive, produce)
            self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)

        for mask in (0o277, 0o777):
            with self.subTest(mask=mask), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "result"
                previous = os.umask(mask)
                try:
                    restore_folder([], target, source=None, vault_crypt=decrypt)
                finally:
                    os.umask(previous)
                self.assertEqual(list(Path(tmp).iterdir()), [target])
                self.assertEqual((target / "nested/data").read_bytes(), b"x")
                for path in [target, *target.rglob("*")]:
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode),
                                     0o700 if path.is_dir() else 0o600)
