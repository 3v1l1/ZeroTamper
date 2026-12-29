"""Cancellation must preserve observed alerts without granting a completed verdict."""
import json
import unittest
from unittest.mock import Mock, patch
from PySide6.QtWidgets import QApplication
from zerotamper import malware, scanner, workers, window


def row(name, status):
    return dict(name=name, status=status, detail='example evidence')


DETECTION = row('ClamAV malware scan', 'DETECTED')
REVIEW = row('Device identity', 'REVIEW')
CLEAR = row('Secure Boot', 'NO FINDING')


class Cancellation(unittest.TestCase):
    def test_core_interruption(self):
        def notify(message):
            if 'privileged' in message:
                raise malware.ScanCancelled()
        with patch.object(scanner, 'snapshot', return_value={}), patch.object(
                scanner, 'compare', return_value=[REVIEW, CLEAR]):
            with self.assertRaises(malware.ScanCancelled) as error:
                scanner.scan(None, notify)
        self.assertEqual(error.exception.alerts, [REVIEW])

    def test_worker_merges_earlier_review_and_interrupted_scan(self):
        exc = malware.ScanCancelled()
        exc.alerts = [DETECTION]
        worker = workers.Worker(None, None, 'Quick')
        events = []
        worker.cancelled.connect(lambda: events.append('cancel'))
        worker.result.connect(lambda _: events.append('result'))
        worker.failure.connect(lambda message: events.append(message))
        with patch.multiple(workers,
                scan=Mock(return_value=dict(snapshot={}, findings=[REVIEW, CLEAR])),
                protected_integrity_result=Mock(return_value=CLEAR),
                collect_startup_persistence=Mock(return_value=CLEAR),
                extra_inventory=Mock(return_value=[]),
                collect_package_finding=Mock(return_value=CLEAR),
                malware_targets=Mock(return_value=([], [])),
                scan_clamav=Mock(side_effect=exc)):
            worker.run()
        self.assertEqual(events, ['cancel'])
        self.assertEqual(worker.cancelled_alerts, [REVIEW, DETECTION])

    def test_cancel_after_capture(self):
        from threading import Event
        stop = Event()
        def capture(child, output, cancelled, timeout):
            output.write(b'/file: Heuristics.Test FOUND\n')
            stop.set()
            return 1, None
        with patch.object(malware, '_capture_clamav', capture), patch(
                'zerotamper.clamav_freshness.probe_database_freshness', return_value=('fresh', 'ok')), patch(
                'subprocess.Popen') as launch:
            with self.assertRaises(malware.ScanCancelled) as error:
                malware.scan_clamav(['/file'], stop.is_set,
                                    lambda _: None, find_executable=lambda _: '/fake', trusted_popen=launch)
        self.assertEqual(error.exception.alerts[0]['status'], 'REVIEW')
        self.assertTrue(error.exception.alerts[0]['coverage_incomplete'])

    def test_only_alerts_survive(self):
        self.assertEqual(malware.observed_alerts([CLEAR,row('X','INFO'),row('Y','NOT CHECKED')]), [])


class CancelGui(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.w = window.Window()
        self.addCleanup(self.w.close)
        self.w.cancel_requested = True

    def test_worker_cancellation(self):
        w = self.w
        w.worker = workers.Worker(None, None, 'Deep')
        w.worker.cancelled_alerts = [REVIEW, DETECTION]
        w.scan_cancelled()
        w.refresh_workspace()
        self.assertIn('cancelled', w.home_result_title.text())
        self.assertIn('cancelled', w.dash_heading.text())
        self.assertNotIn('Completed', w.dash_status.text())
        self.assertEqual(w.tree.topLevelItem(0).text(0), DETECTION['name'])
        self.assertEqual(w.scan_history, [])
        self.assertTrue(w.report['coverage_incomplete'])
        self.assertFalse(w.save.isEnabled())
        self.assertTrue(w.dash_export.isEnabled())
        w.reset_results()
        self.assertIsNone(w.report)

    def test_late_result(self):
        w = self.w
        w.scan_result_ready(dict(findings=[REVIEW,CLEAR], snapshot={'private':1}, completed_at='late'))
        report = json.loads(json.dumps(w.report))
        self.assertTrue(report['cancelled'])
        self.assertNotIn('completed_at', report)
        self.assertEqual(report['snapshot'], {})
        self.assertEqual(report['findings'][0], REVIEW)
        self.assertEqual({r['status'] for r in report['findings'][1:]}, {'NOT CHECKED'})
        w.save_baseline()
        w.run_live_audit('aide')
        w.import_audit_file('AIDE')

    def test_no_alert_no_report(self):
        self.w.scan_result_ready(dict(findings=[CLEAR]))
        self.assertIsNone(self.w.report)
        self.assertEqual(self.w.home_result_title.text(), 'Scan cancelled')

    def test_no_vault_baseline(self):
        w = self.w
        w.scan_result_ready(dict(findings=[REVIEW]))
        with patch.object(w.vault, 'choose_output') as choose:
            w.vault.encrypt_baseline()
        choose.assert_not_called()
        self.assertIn('cancelled', w.vault.status.text())
