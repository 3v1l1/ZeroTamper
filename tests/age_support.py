"""Only integration tests need trusted external age binaries."""
import os
import unittest

from zerotamper.trusted_exec import find_executable


def require_age(*names):
    missing = [name for name in names if not find_executable(name)]
    if missing:
        message = "Trusted tools unavailable: " + ", ".join(missing)
        if os.environ.get("ZEROTAMPER_REQUIRE_AGE") == "1":
            raise RuntimeError(message)
        raise unittest.SkipTest(message)
