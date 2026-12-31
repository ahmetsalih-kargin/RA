"""firmae/settings.py: the FIRMAE_* variables that several programs read. What each
program does with a refused value is tested with that program."""

import re
import subprocess
import sys

import pytest

from firmae import settings

WEEK = 7 * 24 * 3600


def env(name, value):
    return {} if value is None else {name: value}


@pytest.mark.parametrize("value,expected", [(None, None), ("", None), ("0", None), ("1", 1), ("8", 8),
                                            ("0004", 4), ("0008", 8), ("1024", 1024)])
def test_max_parallel_values(value, expected):
    assert settings.max_parallel(env("FIRMAE_MAX_PARALLEL", value)) == expected


@pytest.mark.parametrize("value", ["²", "٣", "+3", " 3", "3 ", "3\n", "3.0", "-1", "00", "00000", "1025",
                                   "10000", "9" * 23, "0x10", "3e2", "abc", "1_0"])
def test_max_parallel_refuses_other_values(value):
    with pytest.raises(ValueError) as e:
        settings.max_parallel({"FIRMAE_MAX_PARALLEL": value})
    assert str(e.value) == ("FIRMAE_MAX_PARALLEL must be a whole number from 1 to 1024 "
                            "(or unset/0 for no limit), not %r" % value)


@pytest.mark.parametrize("value,expected", [(None, None), ("", None), ("0", None), ("000", None), ("5", 5),
                                            ("600", 600), (str(WEEK), WEEK), (str(WEEK + 1), WEEK),
                                            ("9" * 12, WEEK)])
def test_slot_timeout_values(value, expected):
    assert settings.slot_timeout(env("FIRMAE_SLOT_TIMEOUT", value)) == expected


@pytest.mark.parametrize("value", ["²", "٣", "+3", " 3", "3 ", "3\n", "3.0", "-1", "1e3", "abc",
                                   "1000000000000", "0" * 12 + "5", "9" * 5000])
def test_slot_timeout_refuses_other_values(value):
    with pytest.raises(ValueError) as e:
        settings.slot_timeout({"FIRMAE_SLOT_TIMEOUT": value})
    assert str(e.value) == ("FIRMAE_SLOT_TIMEOUT must be a whole number of seconds "
                            "(or unset/0 to wait without limit), not %r" % value[:40])


@pytest.mark.parametrize("stage", ["network", "TAR2DB"])
@pytest.mark.parametrize("value,expected", [
    (None, 123), ("", 123), (" ", 123), ("0", None), ("0" * 5000, None), ("45", 45), (" 45\n", 45),
    ("0" * 5000 + "45", 45), (str(WEEK), WEEK), (str(WEEK + 1), WEEK), ("9" * 12, WEEK),
    # not set: also a number that int() may refuse
    ("9" * 13, 123), ("7" * 5000, 123), ("junk", 123), ("-5", 123), ("+5", 123), ("1.5", 123), ("1h", 123),
    ("²", 123), ("٣", 123), ("4 5", 123),
])
def test_stage_timeout(stage, value, expected):
    assert settings.stage_timeout(stage, 123, env("FIRMAE_TIMEOUT_" + stage.upper(), value)) == expected


@pytest.mark.parametrize("value,expected", [(None, False), ("", False), ("0", False), ("1", True)])
def test_hwmock_values(value, expected):
    assert settings.hwmock_enabled(env("FIRMAE_HWMOCK", value)) is expected


@pytest.mark.parametrize("value", ["2", "true", "yes", "on", " 1", "1 ", "1\n", "01", "-1", "1;rm -rf /",
                                   "\x001", "٣", "1" * 50])
def test_hwmock_refuses_other_values(value):
    with pytest.raises(ValueError) as e:
        settings.hwmock_enabled({"FIRMAE_HWMOCK": value})
    assert str(e.value) == "FIRMAE_HWMOCK must be 0 or 1, not %r" % value[:40]


def test_the_environment_is_the_default(monkeypatch):
    for name, value in (("FIRMAE_MAX_PARALLEL", "3"), ("FIRMAE_SLOT_TIMEOUT", "4"),
                        ("FIRMAE_TIMEOUT_IMAGE", "5"), ("FIRMAE_HWMOCK", "1")):
        monkeypatch.setenv(name, value)
    assert (settings.max_parallel(), settings.slot_timeout(), settings.stage_timeout("image", 9),
            settings.hwmock_enabled()) == (3, 4, 5, True)


def test_the_limit_of_the_analysis_steps_and_of_the_form_is_the_same(repo_root):
    """The two copies that cannot import it."""
    limit = str(settings.MAX_STAGE_TIMEOUT)
    script = (repo_root / "analyses" / "analyses_all.sh").read_text(encoding="utf-8")
    assert re.findall(r'if \[ "\$STEP_LIMIT" -gt (\d+) \]; then STEP_LIMIT=(\d+); fi', script) == [(limit, limit)]
    page = (repo_root / "gui" / "static" / "index.html").read_text(encoding="utf-8")
    assert re.findall(r'<input type="number" id="optTo\w+"[^>]* max="(\d+)"', page) == [limit] * 4


def test_it_loads_where_the_rest_of_firmae_does_not(repo_root):
    """docker-helper.py and the panel import it, the panel also on Windows."""
    code = ("import sys; sys.path.insert(0, sys.argv[1]); sys.modules['fcntl'] = None; import os, re, time; "
            "old = set(sys.modules); import firmae.settings; print(sorted(set(sys.modules) - old))")
    out = subprocess.run([sys.executable, "-I", "-c", code, str(repo_root)], capture_output=True, text=True)
    assert out.stdout.strip() == "['firmae', 'firmae.settings']", out.stderr
