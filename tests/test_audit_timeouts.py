import io
import subprocess
import unittest

from unittest.mock import Mock, patch

from zerotamper import live_audit as client


@patch("zerotamper.live_audit.LIVE_AUDITS_ENABLED", True)
class AuditTimeoutTests(unittest.TestCase):

    def process(self):
        child = Mock()
        child.stdin = io.BytesIO()
        child.wait.return_value = 0
        return child

    def timeout(self):
        return subprocess.TimeoutExpired("audit", 2)

    def test_cooperative_cleanup(self):
        child = self.process()

        self.assertTrue(
            client.finish_audit_process(child)
        )

        self.assertTrue(child.stdin.closed)
        child.wait.assert_called_once_with(
            timeout=client.AUDIT_CLEANUP_WAIT
        )
        child.terminate.assert_not_called()
        child.kill.assert_not_called()

    def test_termination_escalation(self):
        child = self.process()
        child.wait.side_effect = [
            self.timeout(), 0
        ]

        self.assertTrue(
            client.finish_audit_process(child)
        )

        child.terminate.assert_called_once()
        child.kill.assert_not_called()

    def test_kill_escalation(self):
        child = self.process()
        child.wait.side_effect = [
            self.timeout(),
            self.timeout(),
            0,
        ]

        self.assertTrue(
            client.finish_audit_process(child)
        )

        child.terminate.assert_called_once()
        child.kill.assert_called_once()

    def test_privileged_process_permission_denied(self):
        child = self.process()
        child.wait.side_effect = self.timeout()
        child.terminate.side_effect = PermissionError
        child.kill.side_effect = PermissionError

        self.assertFalse(
            client.finish_audit_process(child)
        )

        self.assertTrue(child.stdin.closed)
        self.assertEqual(child.wait.call_count, 3)

    def test_disappearing_process(self):
        child = self.process()
        child.wait.side_effect = [
            self.timeout(), 0
        ]
        child.terminate.side_effect = ProcessLookupError

        self.assertTrue(
            client.finish_audit_process(child)
        )

    def test_audit_deadlines(self):
        for engine, limit in (
            ("lynis", client.AUDIT_CLIENT_TIMEOUT),
            ("integrity", client.INTEGRITY_CLIENT_TIMEOUT),
        ):
            with self.subTest(engine=engine):
                child = self.process()
                child.poll.return_value = None

                with (
                    patch.object(
                        client, "helper_ready",
                        return_value=True
                    ),
                    patch.object(
                        client, "trusted_popen",
                        return_value=child
                    ),
                    patch.object(
                        client.time, "monotonic",
                        side_effect=[0, limit]
                    ),
                ):
                    with self.assertRaisesRegex(
                        ValueError, "timed out"
                    ):
                        client.run_audit(engine)

                self.assertTrue(child.stdin.closed)

    def test_cancel_during_authorization(self):
        child = self.process()
        child.poll.return_value = None

        cancelled = Mock(
            side_effect=[False, True]
        )

        with (
            patch.object(
                client, "helper_ready",
                return_value=True
            ),
            patch.object(
                client, "trusted_popen",
                return_value=child
            ),
        ):
            with self.assertRaisesRegex(
                ValueError, "cancelled"
            ):
                client.run_audit("lynis", cancelled)

        self.assertTrue(child.stdin.closed)

    def test_unconfirmed_cleanup_rejects_results(self):
        child = self.process()
        child.poll.return_value = None
        child.wait.side_effect = self.timeout()
        child.terminate.side_effect = PermissionError
        child.kill.side_effect = PermissionError

        with (
            patch.object(
                client, "helper_ready",
                return_value=True
            ),
            patch.object(
                client, "trusted_popen",
                return_value=child
            ),
        ):
            with self.assertRaisesRegex(
                ValueError, "cleanup could not be confirmed"
            ):
                client.run_audit(
                    "integrity",
                    Mock(side_effect=[False, True])
                )

        self.assertTrue(child.stdin.closed)
        self.assertEqual(child.wait.call_count, 3)


if __name__ == "__main__":
    unittest.main()
