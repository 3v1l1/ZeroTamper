"""Offline review cases. All filesystem changes stay under a temporary home."""
import contextlib
import copy
import locale
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from zerotamper import (malware, persistence, protected_integrity as pi,
                        scan_results, scanner, __version__, DISPLAY_VERSION)
from zerotamper.clamav_freshness import database_freshness
from zerotamper.dashboard_model import finding_view
from zerotamper.mining_assessment import assessment, Evidence

SUMMARY = b"----------- SCAN SUMMARY -----------\nScanned files: 3\nInfected files: 0\n"


class ReleaseChecks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        (self.home/'.config').mkdir()
        (self.home/'bin').mkdir()
        env = patch.dict(os.environ, XDG_CONFIG_HOME=str(self.home/'.config'))
        env.start()
        self.addCleanup(env.stop)

    def scan(self, output=SUMMARY, notes=(), mount='1 0 0:1 / / rw - ext4 /dev/mock rw', code=0):
        def capture(child, stream, cancel, timeout):
            stream.write(output)
            return code, None
        with (patch.object(malware, '_capture_clamav', capture),
              patch('zerotamper.clamav_freshness.probe_database_freshness',return_value=('fresh','fresh')),
              patch.object(Path,'read_text',return_value=mount)):
            return malware.scan_clamav([self.home],lambda:False,lambda x:None,
                skipped=notes,find_executable=lambda _: 'mock',
                trusted_popen=lambda *a,**kw:contextlib.nullcontext())

    def quick(self):
        return malware.malware_targets('Quick',home=self.home)

    def test_localized_and_default(self):
        (self.home/'.config/user-dirs.dirs').write_text('XDG_DOWNLOAD_DIR="$HOME/Téléchargements"\n')
        for name in ('Téléchargements','Downloads'):
            folder=self.home/name
            folder.mkdir()
            (folder/'sample').touch()
            paths, notes=self.quick()
            self.assertIn(folder/'sample',paths)
            self.assertIn(self.home/'Téléchargements/sample',paths)
            self.assertEqual(self.scan(notes=notes)['status'],'NO FINDING')

    def test_missing_downloads(self):
        paths, notes = self.quick()
        self.assertIn(self.home/'bin',paths)
        self.assertEqual(self.scan(notes=notes)['status'],'NOT CHECKED')

    def test_expansion_refused(self):
        (self.home/'.config/user-dirs.dirs').write_text('XDG_DOWNLOAD_DIR="$HOME/../other"')
        self.assertTrue(self.scan(notes=self.quick()[1])['coverage_incomplete'])

    def test_mount(self):
        for mt in ('',f'1 0 1:2 / {self.home}/efi rw - vfat /dev/mock rw'):
            result=self.scan(mount=mt)
            self.assertTrue(result['coverage_incomplete'])
            self.assertEqual(result['status'],'NOT CHECKED')

    def test_metrics(self):
        out=SUMMARY+b"file: Test.Signature FOUND\n"+SUMMARY.replace(b'files: 0',b'files: 1')
        result=self.scan(out,code=1)
        self.assertEqual(result['status'],'DETECTED')
        self.assertEqual(dict(finding_view(result)['stats'])['Infected files'],'1')

    def test_ambiguous_summary(self):
        for out in (b'Scanned files: 3\nInfected files: 0\n',SUMMARY+b'Infected files: 0\n'):
            self.assertEqual(self.scan(out)['status'],'NOT CHECKED')

    def test_metrics_outside_display(self):
        row=self.scan(SUMMARY+b'Total errors: 3\n'+b'line\n'*60000)
        self.assertEqual(row['status'],'NOT CHECKED')
        self.assertIn('Scanner errors: 3',row['detail'])

    def test_lost_directory(self):
        old=dict(schema=1,files={k:dict(state='absent') for k in pi.FIXED_FILES},
                 directories=dict.fromkeys(pi.FIXED_DIRECTORIES,'complete'))
        now=copy.deepcopy(old)
        old['files']['/etc/sudoers.d/test']=dict(state='hashed',sha256='b'*64,uid=0,gid=0,mode=0o600,size=1)
        now['directories']['/etc/sudoers.d']='unavailable'
        row=pi.compare_protected_inventory(now,old)
        self.assertEqual(row['status'],'REVIEW')
        self.assertEqual(row['protected_coverage']['changed'],0)
        self.assertIn('verification',finding_view(row)['summary'])

    def test_native_file(self):
        old={'files':{'/etc/hosts':'a'*64}}
        now={'files':{'/etc/hosts':'unavailable'}}
        self.assertEqual(scan_results.protected_integrity_result(now,old)['status'],'REVIEW')
        self.assertEqual(scan_results.protected_integrity_result(now,now)['status'],'NOT CHECKED')

    def test_oversize(self):
        f=self.home/'.bashrc'
        f.touch()
        old=persistence.collect_persistence([],files=[f])
        with f.open('wb') as stream:
            stream.truncate(persistence.MAX_FILE+1)
        now=persistence.collect_persistence([],files=[f])
        persistence.validate_persistence_inventory(now)
        result=persistence.compare_persistence(now,{'persistence_v2':old})
        self.assertEqual(result['status'],'REVIEW')
        self.assertEqual(result['persistence']['changed'],1)
        self.assertEqual(result['persistence']['removed'],0)

    def test_gap_scope(self):
        f=self.home/'.bashrc'
        f.touch()
        old=persistence.collect_persistence([],files=[f])
        f.unlink()
        now=persistence.collect_persistence([],files=[f])
        for path,status in [('/var/spool/cron','REVIEW'),(str(f),'NOT CHECKED'),
                            (str(self.home),'NOT CHECKED')]:
            now['notes']=[persistence.CONTENT_ONLY,repr(path)+': denied']
            row=persistence.compare_persistence(now,{'persistence_v2':old})
            self.assertEqual(row['status'],status)
            if status=='REVIEW':
                self.assertIn('require review',finding_view(row)['summary'])

    def test_mask(self):
        directory=self.home/'systemd'
        directory.mkdir()
        link=directory/'mock.service'
        link.symlink_to('/dev/null')
        data=persistence.collect_persistence([directory])
        self.assertEqual(data['entries'][str(link)]['target'],'/dev/null')
        self.assertFalse(data['notes'])
        self.assertEqual(persistence.compare_persistence(data,{'persistence_v2':data})['status'],'NO CHANGE')

    def test_version(self):
        self.assertRegex(__version__, r'^\d+\.\d+\.\d+((rc|b)\d+)?$')
        self.assertEqual(__version__, '0.9.0b1')
        self.assertEqual(DISPLAY_VERSION, 'v0.9.0-beta.1')
        root = Path(__file__).parents[1]
        for doc in ('README.md', 'CHANGELOG.md', 'docs/USER-GUIDE.md'):
            self.assertIn(DISPLAY_VERSION, (root / doc).read_text())

    def test_public_documentation(self):
        root = Path(__file__).parents[1]
        for name, title in [('README.md', '# ZeroTamper'), ('CHANGELOG.md', '# Changelog')]:
            content = (root / name).read_text()
            self.assertEqual(content.splitlines()[0], title)
            self.assertNotRegex(content, r'(?i)rc[0-9]+')
        self.assertIn('## Unreleased', (root / 'CHANGELOG.md').read_text())
        self.assertTrue((root / 'docs/ZeroTamper-User-Guide.pdf').is_file())

    def test_deep_directories(self):
        for d in ('usr/libexec','usr/etc'):
            (self.home/d).mkdir(parents=True)
        paths,_=malware.malware_targets('Deep',home=self.home/'bin',system_root=self.home)
        for d in ('usr/libexec','usr/etc'):
            self.assertIn(self.home/d,paths)

    def test_partial_status(self):
        row={'name':'Administrator protected integrity','status':'NOT CHECKED','detail':'',
             'protected_coverage':dict(changed=0,matched=1,absent=0,unverified=1,
                                       incomplete_directories=0,directory_changes=0)}
        self.assertIn('partial',finding_view(row)['summary'])

    def test_mining_status(self):
        self.assertEqual(assessment(*[{'status':'NOT CHECKED'} for _ in range(4)],Evidence())['status'],'NOT CHECKED')

    def test_date(self):
        prior=locale.setlocale(locale.LC_TIME)
        self.addCleanup(locale.setlocale,locale.LC_TIME,prior)
        for loc in ('C','fr_FR.UTF-8','de_DE.UTF-8'):
            try:
                locale.setlocale(locale.LC_TIME,loc)
            except locale.Error:
                continue
            now=time.mktime((2026,12,16,12,58,45,0,0,-1))
            self.assertEqual(database_freshness('ClamAV 1.5.5/28213/Wed Dec 16 11:58:45 2026',now)[0],'fresh')

    def test_cancel(self):
        with self.assertRaises(malware.ScanCancelled):
            scanner.scan(malware=True,cancelled=lambda:True)

    def test_partial_label(self):
        from zerotamper.dashboard_reasons import coverage_reason
        data = persistence.collect_persistence([],files=[])
        data["notes"] = ["Permission denied"]
        row = persistence.compare_persistence(data,{"persistence_v2":data})
        self.assertEqual(coverage_reason(row),"Partial check")

    def test_missing_service_reference(self):
        from zerotamper import clamav_updates as updater
        with (patch.object(updater, "inspect", return_value=updater.State()),
              patch.object(updater, "signatures", return_value=""),
              patch.object(updater, "trusted_run") as command):
            updater.check("enable",None)
            command.assert_not_called()

    def test_duplicate_config(self):
        (self.home/'.config/user-dirs.dirs').write_text(
            'XDG_DOWNLOAD_DIR="$HOME/First"\nXDG_DOWNLOAD_DIR="$HOME/Second"')
        self.assertTrue(self.scan(notes=self.quick()[1])['coverage_incomplete'])

    def test_detected_beats_gap(self):
        result = self.scan(b'sample: Test.Signature FOUND\n'+SUMMARY.replace(b'files: 0',b'files: 1'),
                           notes=['Missing download folder'],code=1)
        self.assertEqual(result['status'],'DETECTED')
        self.assertTrue(result['coverage_incomplete'])
