"""Synthetic inventories and engine output only."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from zerotamper import persistence as p
from zerotamper.dashboard_model import beginner_view, finding_view
from test_rc6_clamav import scan, LIMIT, SUMMARY, HIT


class LostStartup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.target = self.base / "z-autostart"

    def test_flooded_notes(self):
        first = self.base / 'a'
        first.mkdir()
        self.target.mkdir()
        for index in range(p.MAX_NOTES + 3):
            os.mkfifo(first / str(index))
        roots = [first, self.target]
        old = p.collect_persistence(roots)
        self.assertEqual(p.compare_persistence(old, {'persistence_v2':old})['status'], 'NOT CHECKED')
        other = self.target.rename(self.base / 'moved')
        self.target.symlink_to(other)
        current = json.loads(json.dumps(p.collect_persistence(roots)))
        self.assertEqual(len(current['notes']), p.MAX_NOTES + 1)
        result = p.compare_persistence(current, {'persistence_v2': old})
        self.assertEqual(result['status'], 'REVIEW')
        self.assertIn('Path verification lost', result['detail'])
        self.assertIn(str(self.target), result['detail'])
        self.assertEqual(p.compare_persistence(current, {'persistence_v2': current})['status'], 'NOT CHECKED')

    def test_invalid_overflow(self):
        old = p.collect_persistence([self.target])
        old['notes'] = ['gap'] * p.MAX_NOTES + ['Additional limitations omitted.']
        for extra in ([], ['../bad'], ['/outside'], [str(self.target)]*2, 'invalid', [None]):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                p.validate_persistence_inventory(dict(old, overflow_failures=extra))

    def check_replacement(self, big, folder):
        self.target.write_bytes(b'x' * (p.MAX_FILE + 1 if big else 3))
        real_open = os.open
        def limited(name, *args, **kwargs):
            if name == self.target.name and not big:
                raise PermissionError('unreadable')
            return real_open(name,*args,**kwargs)
        with patch.object(os, 'open', limited):
            old = p.collect_persistence([],files=[self.target])
        self.assertEqual(old['entries'][str(self.target)]['type'], 'unreadable')
        self.assertEqual(p.compare_persistence(old,{'persistence_v2':old})['status'],'NOT CHECKED')
        self.target.unlink()
        if folder:
            self.target.mkdir()
        else:
            os.mkfifo(self.target)
        current = p.collect_persistence([],files=[self.target])
        result = p.compare_persistence(current, {'persistence_v2': old})
        self.assertEqual(result['status'], 'REVIEW')
        self.assertIn('Path verification lost', result['detail'])

    def test_large_to_folder(self): self.check_replacement(True,True)
    def test_large_to_fifo(self): self.check_replacement(True,False)
    def test_unreadable_to_folder(self): self.check_replacement(False,True)
    def test_unreadable_to_fifo(self): self.check_replacement(False,False)


class Diagnostics(unittest.TestCase):
    def test_clean_result_explains_archive_scope(self):
        self.assertIn('archive members', beginner_view(scan(SUMMARY))['action'])

    def test_time_limit_preserves_status(self):
        from zerotamper.malware import TIME_LIMIT
        row=scan(LIMIT,-15,TIME_LIMIT)
        row['clamav_run']['timeout_seconds']=300
        view=beginner_view(row)
        self.assertIn('time limit',view['summary'])
        self.assertNotIn('Deep Scan',view['action'])
        self.assertEqual(row['status'],'REVIEW')

    def test_limit_counts(self):
        row = scan(LIMIT*2 + LIMIT.replace(b'MaxFileSize',b'MaxFiles') + SUMMARY,1)
        self.assertEqual(row['clamav_run']['limit_counts'],{'MaxFileSize':2,'MaxFiles':1})
        self.assertEqual(dict(finding_view(row)['stats'])['File size alerts'],'2')
        self.assertEqual(row['status'],'REVIEW')
        self.assertIn('Oversized archive',beginner_view(row)['action'])

    def test_diagnostic_counts(self):
        row = scan(b'ERROR: /private/file: permission denied\nWARNING: data\n'+SUMMARY+b'Total errors: 4\n',2)
        self.assertEqual(row['clamav_run']['diagnostic_lines'],{'access':1,'warning':1})
        self.assertEqual(dict(finding_view(row)['stats'])['Scanner errors'],'4')
        self.assertEqual(row['status'],'NOT CHECKED')
        self.assertNotIn('private',json.dumps(row['clamav_run']))

    def test_unknown_limit_does_not_leak(self):
        row=scan(HIT+LIMIT.replace(b'MaxFileSize',b'PrivateName')+SUMMARY,1)
        self.assertNotIn('PrivateName',json.dumps(row['clamav_run']))
        self.assertEqual(row['status'],'DETECTED')

    def test_scope_gaps(self):
        row=scan(SUMMARY)
        row['clamav_run'].update(excluded_mounts=2,skipped_targets=3)
        view=finding_view(row)
        self.assertEqual(dict(view['stats'])['Excluded mounts'],'2')
        self.assertEqual(dict(view['stats'])['Scope gaps'],'3')
        self.assertIn('Nested filesystems',view['summary'])
