"""ClamAV signature database freshness assessment."""

import re
import time
from datetime import datetime
import subprocess

from zerotamper.trusted_exec import trusted_run


FRESH_SECONDS = 24 * 3600
STALE_SECONDS = 48 * 3600
CLOCK_TOLERANCE = 300


def database_freshness(output, now=None):
    """Assess the reported database timestamp, not file mtime."""
    unknown = (
        "unverified",
        "ClamAV signature database date could not be verified."
    )

    if not isinstance(output, str) or len(output) > 512:
        return unknown

    match = re.fullmatch(
        r"ClamAV\s+([^\s/]+)/(\d+)/([^\r\n]+)",
        output.strip()
    )

    if not match:
        return unknown

    engine, revision, date = match.groups()

    try:
        # The child runs with LC_ALL=C. Parse English tokens without
        # changing the GUI process locale or assuming UTC.
        weekday, month, day, clock, year = date.split()
        months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
        if not re.fullmatch(r"[0-9]{1,2}",day) or not re.fullmatch(r"[0-9]{4}",year):
            return unknown
        if weekday not in "Mon Tue Wed Thu Fri Sat Sun".split():
            return unknown
        if not re.fullmatch(r"[0-9]{2}:[0-9]{2}:[0-9]{2}", clock):
            return unknown
        dt = datetime(int(year), months.index(month)+1, int(day),
                      *map(int, clock.split(":")))
        timestamp = time.mktime(dt.timetuple())
    except (ValueError, OverflowError, OSError):
        return unknown

    age = (time.time() if now is None else now) - timestamp

    if age < -CLOCK_TOLERANCE:
        return (
            "unverified",
            "ClamAV database timestamp is in the future."
        )

    age = max(0, age)

    if age <= FRESH_SECONDS:
        state = "fresh"
    elif age <= STALE_SECONDS:
        state = "aging"
    else:
        state = "stale"

    return state, (
        f"ClamAV engine: {engine}\n"
        f"Database revision: {revision}\n"
        f"Database date (reported): {date}\n"
        f"Database age: {age / 3600:.1f} hours\n"
        f"Signature freshness: {state.upper()}"
    )


def probe_database_freshness(executable):
    try:
        result = trusted_run(
            [executable, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=True
        )
        return database_freshness(result.stdout)

    except (
        OSError, ValueError, RuntimeError,
        subprocess.SubprocessError
    ):
        return (
            "unverified",
            "Unable to verify ClamAV signature freshness."
        )
