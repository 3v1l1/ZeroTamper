import unittest
from unittest.mock import Mock, patch

from zerotamper import __main__ as app

from zerotamper import window as _window_module


Window = next(
    cls for cls in vars(app).values()
    if isinstance(cls, type)
    and "load_file" in vars(cls)
    and "accept_baseline" in vars(cls)
)


class BaselineTrustTests(unittest.TestCase):

    def rejected_import(self, window):
        with (
            patch.object(_window_module, "QFileDialog") as dialog,
            patch.object(_window_module, "QMessageBox") as message,
            patch.object(
                _window_module, "baseline_read",
                return_value=b"test"
            ),
            patch.object(
                _window_module, "verify_baseline",
                side_effect=ValueError("Invalid signature")
            ),
        ):
            dialog.getOpenFileName.side_effect = [
                ("invalid.json", ""),
                ("public.pem", ""),
            ]

            Window.load_file(window)

            message.warning.assert_called_once()

            return message.warning.call_args.args

    def test_existing_baseline_preserved(self):
        window = Mock()

        baseline = {"identity": "a" * 64}
        report = {"findings": []}

        window.baseline = baseline
        window.baseline_fingerprint = "b" * 64
        window.report = report
        window.baseline_rejected = False

        warning = self.rejected_import(window)

        window.clear_baseline.assert_not_called()
        window.accept_baseline.assert_not_called()
        window.reset_results.assert_not_called()

        self.assertIs(window.baseline, baseline)
        self.assertIs(window.report, report)
        self.assertFalse(window.baseline_rejected)

        self.assertIn(
            "Previously verified baseline retained",
            warning[2]
        )

    def test_initial_invalid_baseline_rejected(self):
        window = Mock()

        window.baseline = None
        window.baseline_fingerprint = None

        self.rejected_import(window)

        window.clear_baseline.assert_called_once_with(True)
        window.accept_baseline.assert_not_called()

    def test_cancelled_import_preserves_baseline(self):
        window = Mock()

        with (
            patch.object(_window_module, "QFileDialog") as dialog,
            patch.object(_window_module, "verify_baseline") as verify,
        ):
            dialog.getOpenFileName.return_value = ("", "")

            Window.load_file(window)

            verify.assert_not_called()
            window.clear_baseline.assert_not_called()
            window.accept_baseline.assert_not_called()


if __name__ == "__main__":
    unittest.main()
