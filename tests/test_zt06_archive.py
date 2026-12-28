"""ZT-06. Reject non-restorable trees before starting the vault pipeline."""
import os
import shutil
import stat
from contextlib import nullcontext
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from zerotamper import archive as a, vault_crypto as v


class FolderChecks(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base = Path(t.name)
        self.folder = self.base / 'source'
        self.folder.mkdir()
        self.item = self.folder / 'sample'
        self.out = self.base / 'out.tar.gz.age'

    def rejected(self, name='sample', **limits):
        with patch.multiple(a, **limits) if limits else nullcontext(), \
                patch.object(v, 'trusted_popen', side_effect=AssertionError('tar started')), \
                patch.object(v, 'age_command', return_value='/usr/bin/tar'), \
                self.assertRaises(ValueError) as error:
            v.vault_crypt([], self.out, folder=self.folder)
        self.assertIn(name, str(error.exception))
        self.assertFalse(self.out.exists())
        self.assertFalse(list(self.base.glob('.zerotamper-*')))

    def test_symlink(self):
        self.item.symlink_to(self.folder)
        self.rejected()

    def test_dangling(self):
        self.item.symlink_to('missing')
        self.rejected()

    def test_linked_root(self):
        real = self.base / 'real'
        self.folder.rename(real)
        self.folder.symlink_to(real)
        self.rejected('source')

    def test_hard_link(self):
        self.item.touch()
        os.link(self.item, self.folder / 'sample2')
        self.rejected()

    def test_fifo(self):
        os.mkfifo(self.item)
        self.rejected()

    def test_socket(self):
        self.item.touch()
        real_stat = os.stat
        def socket_entry(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if path == 'sample':
                return SimpleNamespace(st_mode=stat.S_IFSOCK)
            return info
        with patch.object(os, 'stat', socket_entry):
            self.rejected()

    def test_entries(self):
        self.item.touch()
        self.rejected(ARCHIVE_MAX_ENTRIES=1)

    def test_depth(self):
        self.item.mkdir()
        (self.item / 'nested').touch()
        self.rejected(ARCHIVE_MAX_DEPTH=2)

    def test_path_bytes(self):
        (self.folder / 'sampleé').touch()
        self.rejected(ARCHIVE_MAX_PATH=len('source/sampleé'))

    def test_file_limit(self):
        self.item.write_bytes(b'abc')
        self.rejected(ARCHIVE_MAX_FILE=2)

    def test_combined_limit(self):
        self.item.write_bytes(b'ab')
        (self.folder / 'sample2').write_bytes(b'cd')
        self.rejected(ARCHIVE_MAX_TOTAL=3)

    def test_metadata(self):
        (self.folder / ('sample' * 20)).touch()
        self.rejected(ARCHIVE_MAX_METADATA=50)

    def test_metadata_total(self):
        for n in (20, 21):
            (self.folder / ('sample' * n)).touch()
        self.rejected(ARCHIVE_MAX_METADATA_TOTAL=200)

    def test_stream_limit(self):
        self.item.write_bytes(b'x' * 10240)
        self.rejected(ARCHIVE_MAX_STREAM=10240)

    def test_existing_output(self):
        self.out.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            v.vault_crypt([], self.out, folder=self.folder)
        self.assertEqual(self.out.read_bytes(), b'keep')

    @staticmethod
    def copy_stream(args, *, stdin, stdout, **kwargs):
        # Isolate the real tar producer and extractor without requiring a key.
        shutil.copyfileobj(stdin, stdout)
        return SimpleNamespace(returncode=0)

    def stream(self, consumer):
        with patch.object(v, 'bounded_age_argv', return_value=[]), \
                patch.object(v, 'trusted_run', side_effect=consumer):
            v.vault_crypt([], self.out, folder=self.folder)

    def test_actual_tar_roundtrip(self):
        self.item.mkdir()
        name = 'sample' * 21
        (self.item / name).write_bytes(bytes(range(256)))
        (self.folder / 'empty').mkdir()
        with patch.multiple(a, ARCHIVE_MAX_FILE=256, ARCHIVE_MAX_TOTAL=256,
                            ARCHIVE_MAX_DEPTH=3, ARCHIVE_MAX_ENTRIES=4):
            self.stream(self.copy_stream)
            dest = self.base / 'dest'
            dest.mkdir()
            restored = a.extract_private_folder(self.out, dest)
        self.assertEqual((restored / 'sample' / name).read_bytes(), bytes(range(256)))
        self.assertTrue((restored / 'empty').is_dir())

    def test_change_before_publication(self):
        self.item.touch()
        def change(*args, **kw):
            result = self.copy_stream(*args, **kw)
            self.item.write_bytes(b'changed')
            return result
        with self.assertRaises((ValueError, RuntimeError)):
            self.stream(change)
        self.assertFalse(self.out.exists())
        self.assertFalse(list(self.base.glob('.zerotamper-*')))
