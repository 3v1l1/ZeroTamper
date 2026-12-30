import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from zerotamper import coverage_walk
from zerotamper.malware import _scan_clamav_evidence, ScanCancelled
from zerotamper.mining_startup import inspect_text


class AlertRetention(unittest.TestCase):
    def test_split_name_preserves_signature_without_guessing_path(self):
        out = io.BytesIO(b'/d/marker\n: ZT.Marker FOUND\n')
        detected, _, _, _, malformed, examples = _scan_clamav_evidence(out)
        self.assertTrue(detected)
        self.assertTrue(malformed)
        self.assertIn('ZT.Marker', examples['signature'][0])
        self.assertIn('filename unavailable', examples['signature'][0])

    def test_pending_limit_keeps_sibling_subvolume_and_queued_work(self):
        with tempfile.TemporaryDirectory() as root:
            parent = Path(root).stat()
            entries = []
            for name in ('queued', 'overflow1', 'overflow2', 'subvolume'):
                entry = MagicMock()
                entry.name = name
                entry.is_dir.return_value = True
                entry.stat.return_value = SimpleNamespace(
                    st_dev=parent.st_dev + int(name == 'subvolume'), st_ino=256)
                entries.append(entry)
            listing = MagicMock()
            listing.__enter__.return_value = entries
            empty = MagicMock()
            empty.__enter__.return_value = []
            queued = SimpleNamespace(st_dev=parent.st_dev, st_ino=256)
            with patch.object(coverage_walk, 'PENDING_LIMIT', 1), \
                 patch('os.open', side_effect=[100, 101]), patch('os.close'), \
                 patch('os.access', return_value=True), \
                 patch('os.fstat', side_effect=[parent, queued]), \
                 patch('os.scandir', side_effect=[listing, empty]) as scan:
                extra, problems, _ = coverage_walk.walk_coverage(
                    [root], [], lambda _: True, cancelled=lambda: False,
                    deadline=float('inf'), cancel_error=ScanCancelled)
            self.assertEqual(extra, [str(Path(root) / 'subvolume')])
            self.assertEqual(scan.call_count, 2)
            self.assertEqual(problems, 1)

    def test_shell_keywords(self):
        for line in (b'while true; do /tmp/xmrig; done', b'if true; then /tmp/xmrig; fi',
                     b'! /tmp/xmrig', b'{ /tmp/xmrig; }'):
            self.assertIsNotNone(inspect_text(line, 'shell')[0], line)
        for line in (b'if true; then echo xmrig; fi', b'while true; do grep xmrig; done'):
            self.assertIsNone(inspect_text(line, 'shell')[0], line)
