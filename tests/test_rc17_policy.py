import os
import unittest
from unittest.mock import patch
from zerotamper import __version__, qt_release
import age_support


class PolicyTests(unittest.TestCase):
    def test_exception_is_version_specific(self):
        with patch.object(qt_release, "check_runtime", side_effect=ValueError("blocked")):
            self.assertIn("LOCAL EVALUATION", qt_release.check_startup(qt_release.QT_EXCEPTION_VERSION))
            for version in ("0.9.0", "0.9.0rc999"):
                with self.assertRaises(SystemExit):
                    qt_release.check_startup(version)

    def test_beta_cannot_inherit_the_local_exception(self):
        self.assertEqual(qt_release.QT_EXCEPTION_VERSION, "0.9.0rc17")
        self.assertNotEqual(__version__, qt_release.QT_EXCEPTION_VERSION)
        with patch.object(qt_release, "check_runtime", side_effect=ValueError("blocked")):
            with self.assertRaisesRegex(SystemExit, "Public build blocked"):
                qt_release.check_startup(__version__)

    def test_patched_build(self):
        with patch.object(qt_release, "check_runtime", return_value="6.12.2"):
            self.assertIsNone(qt_release.check_startup("0.9.0"))
            self.assertIsNone(qt_release.check_startup(__version__))

    def test_optional_and_required_age(self):
        with patch.object(age_support, "find_executable", return_value=None):
            for value, error in (("0", unittest.SkipTest), ("1", RuntimeError)):
                with patch.dict(os.environ, ZEROTAMPER_REQUIRE_AGE=value):
                    with self.assertRaises(error):
                        age_support.require_age("age")
