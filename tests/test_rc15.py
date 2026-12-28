"""Compact gap coverage, portable references and Qt release requirements."""
import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import persistence as p, qt_release as qt


class Compact(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.file = self.root/'entry'
        self.file.write_text('sample')
        self.old = p.collect_persistence([self.root])
        for n in range(150):
            os.mkfifo(self.root/('z'*100 + str(n)))
        with patch.object(p,'MAX_GAP_BYTES',1200):
            self.current = p.collect_persistence([self.root])
        self.assertLessEqual(len(json.dumps(self.current['overflow_gap_ids'])),1200)
        p.validate_persistence_inventory(self.current)

    def test_portable(self):
        original = copy.deepcopy(self.current)
        snap = {'persistence_v2':self.current}
        new = p.baseline_snapshot(snap)
        ref = new['persistence_v2']
        self.assertEqual(self.current,original)
        self.assertNotIn('overflow_gap_ids',ref)
        self.assertEqual(ref['notes'],original['notes'])
        self.assertEqual(ref['entries'],original['entries'])
        self.assertEqual(ref['overflow_failures'],original['overflow_failures'])
        self.assertEqual(p.compare_persistence(self.current,new)['status'],'NOT CHECKED')

    def test_rc14_paths(self):
        normal = p.collect_persistence([self.root])
        self.assertIn('overflow_gaps',normal)
        ref=p.baseline_snapshot({'persistence_v2':normal})['persistence_v2']
        self.assertNotIn('overflow_gaps',ref)
        self.assertEqual(ref['overflow_failures'],normal['overflow_failures'])
        self.assertIn('overflow_gaps',normal)

    def test_missing_outside_and_inside(self):
        self.current['entries'].pop(str(self.file))
        def compare():
            return p.compare_persistence(self.current,{'persistence_v2':self.old})['status']
        self.assertEqual(compare(),'REVIEW')
        self.current['overflow_gap_ids']=sorted(self.current['overflow_gap_ids']+[p._gap_id(self.root)])
        self.assertEqual(compare(),'NOT CHECKED')

    def test_invalid_tables(self):
        ids = self.current['overflow_gap_ids']
        for bad in ([],['x'],ids[:-1],ids+ids,ids[::-1],['a'*40]*4400):
            with self.assertRaises(ValueError):
                p.baseline_snapshot({'persistence_v2':dict(self.current,overflow_gap_ids=bad)})
        with self.assertRaises(ValueError):
            p.validate_persistence_inventory(dict(self.current,overflow_gaps=[str(self.root)]))

    def test_legacy_exhausted(self):
        legacy=copy.deepcopy(self.current)
        legacy.pop('overflow_gap_ids')
        legacy['notes'][-1]=p.GAP_LIMIT
        ref = p.baseline_snapshot({'persistence_v2':legacy})['persistence_v2']
        self.assertEqual(ref['notes'][-1],'Additional limitations omitted.')
        self.assertEqual(legacy['notes'][-1],p.GAP_LIMIT)


class Release(unittest.TestCase):
    def test_affected_and_unknown(self):
        for version in ['6.12.1','6.12.0','6.11.3','6.12.2rc1','invalid']:
            with self.assertRaises(ValueError):
                qt.check_versions(version,version,version)

    def test_fixed_floor(self):
        qt.check_versions('6.12.2','6.12.2','6.12.2')
        with self.assertRaises(ValueError):
            qt.check_versions('6.12.2','6.12.1','6.12.1')

    def test_pin(self):
        lock = (Path(__file__).parents[1]/'requirements.txt').read_text()
        with self.assertRaises(ValueError):
            qt.check_lock(lock,'6.12.2')
        qt.check_lock(lock.replace('6.12.1','6.12.2'),'6.12.2')
