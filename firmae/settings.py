"""FIRMAE_* variables that more than one program reads: the pipeline, the scripts,
docker-helper.py and the panel. os and re only: the last two also run where the
rest of firmae/ does not (Windows has no fcntl).

A value that is refused raises ValueError with the text for the user; the callers
turn it into their own error. environ=None: os.environ."""

import os
import re

MAX_PARALLEL_LIMIT = 1024
MAX_STAGE_TIMEOUT = 7 * 24 * 3600   # upper bound of FIRMAE_TIMEOUT_* and FIRMAE_SLOT_TIMEOUT (seconds)

_PARALLEL_RE = re.compile(r"[0-9]{1,4}")
_SECONDS_RE = re.compile(r"[0-9]{1,12}")


def _value(name, environ):
    return (os.environ if environ is None else environ).get(name)


def max_parallel(environ=None):
    """FIRMAE_MAX_PARALLEL: None (no limit) when unset, "" or "0"; otherwise
    ASCII digits 1..1024. Anything else ("+3", " 3", "3.0", "-1", "²", "00",
    "1025", ...) raises ValueError: a limit that was asked for is never
    silently dropped."""
    value = _value("FIRMAE_MAX_PARALLEL", environ)
    if value is None or value in ("", "0"):
        return None
    if not _PARALLEL_RE.fullmatch(value) or not 1 <= int(value) <= MAX_PARALLEL_LIMIT:
        raise ValueError("FIRMAE_MAX_PARALLEL must be a whole number from 1 to %d "
                         "(or unset/0 for no limit), not %r" % (MAX_PARALLEL_LIMIT, value[:40]))
    return int(value)


def slot_timeout(environ=None):
    """FIRMAE_SLOT_TIMEOUT: how long (seconds) a run waits for a free slot.
    None (wait as long as it takes) when unset, "" or "0"; otherwise ASCII
    digits, at most 12 of them (more raises ValueError, like any other
    character); values above a week are cut to a week."""
    value = _value("FIRMAE_SLOT_TIMEOUT", environ)
    if value is None or value == "":
        return None
    # refused, unlike a bad FIRMAE_TIMEOUT_*: without a default to use instead, the run would wait for ever
    if not _SECONDS_RE.fullmatch(value):
        raise ValueError("FIRMAE_SLOT_TIMEOUT must be a whole number of seconds "
                         "(or unset/0 to wait without limit), not %r" % value[:40])
    return min(int(value), MAX_STAGE_TIMEOUT) or None


def stage_timeout(stage, default, environ=None):
    """default, or FIRMAE_TIMEOUT_<STAGE> when set to a non-negative integer (0: none).
    Anything else (also a number with more than 12 significant digits, which
    int() may refuse) is "not set"; larger values than a week are cut to a week.
    analyses/analyses_all.sh has the same rule in Bash for its steps."""
    value = (_value("FIRMAE_TIMEOUT_%s" % stage.upper(), environ) or "").strip()
    if value.isascii() and value.isdigit():
        digits = value.lstrip("0")
        if len(digits) > 12:
            return default
        return min(int(digits or "0"), MAX_STAGE_TIMEOUT) or None
    return default


def hwmock_enabled(environ=None):
    """FIRMAE_HWMOCK: unset, "" or "0" -> False, "1" -> True, anything else is
    refused (ValueError)."""
    value = _value("FIRMAE_HWMOCK", environ)
    if value is None or value in ("", "0"):
        return False
    if value == "1":
        return True
    raise ValueError("FIRMAE_HWMOCK must be 0 or 1, not %r" % value[:40])
