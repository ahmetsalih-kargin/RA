"""One place for what the pipeline tells the user and what it records.

Console: the familiar "[*] ..", "[+] ..", "[-] .." lines (docker-helper.py and
users read them), unchanged.
Log file scratch/<IID>/firmae.log: every line with a timestamp, level, image id
and stage, e.g.
    2026-11-04T12:00:01 INFO  [iid=42][image] building QEMU image
Lines said before the image id is known are buffered and written once it is.
Nothing secret is logged (no passwords, no connection strings).
File names, database errors and stage output are not ours: control characters
in them reach neither the terminal nor the log file (one_line).
Whoever reads the console may go away during a run (a closed terminal or panel, `| head`):
the run and its cleanup go on without it, only the log file gets the rest.
"""

import atexit
import contextlib
import datetime
import errno
import os
import sys
import traceback

_COLORS = {"-": "\033[31m", "+": "\033[32m", "*": ""}
_LEVEL = {"-": "ERROR", "+": "INFO", "*": "INFO"}
_GONE = (errno.EPIPE, errno.EIO, errno.EBADF)     # EIO: a terminal that was closed


def one_line(text):
    """`text` in one line without control, format (bidi) and other characters that
    str.isprintable() rejects ("?", as scripts/util.py's printable(), which needs
    psycopg2). A byte of a file name that is not UTF-8 is shown as \\xNN."""
    return "".join("\\x%02x" % (ord(c) - 0xdc00) if "\udc80" <= c <= "\udcff" else c if c.isprintable() else "?"
                   for c in " ".join(text.expandtabs(1).splitlines()))


class Reporter:
    def __init__(self, out=None, color=None):
        self.out = out or sys.stdout
        self.color = self.out.isatty() if color is None else color
        self.iid = None
        self.stage = "-"
        self._file = None
        self._pending = []
        self._flush_at_exit = False

    def bind(self, iid, logfile):
        self.iid = iid
        self._file = open(logfile, "a", buffering=1, encoding="utf-8", errors="backslashreplace")
        pending, self._pending = self._pending, []
        for line in pending:
            self._append(line)

    def close(self):
        """End of one firmware: the next one's first lines must not carry this id."""
        if self._file:
            with contextlib.suppress(OSError):
                self._file.close()
            self._file = None
        self.iid = None
        self.stage = "-"
        self._pending = []

    def say(self, kind, message, stage=None):
        if stage:
            self.stage = stage
        mark = "[%s%s%s]" % (_COLORS[kind], kind, "\033[0m" if _COLORS[kind] else "") if self.color else "[%s]" % kind
        self._print("%s %s\n" % (mark, one_line(message)))
        self._record(_LEVEL[kind], message)

    def info(self, message, stage=None):
        self.say("*", message, stage)

    def ok(self, message, stage=None):
        self.say("+", message, stage)

    def error(self, message, stage=None):
        self.say("-", message, stage)

    def plain(self, message):
        """Console-only text (separators, blank lines), written as it is."""
        self._print(message + "\n")

    def debug(self, message):
        self._record("DEBUG", message)

    def trace(self, error):
        """The traceback of `error`: to the log file, or to the console as long as
        there is none."""
        for line in "".join(traceback.format_exception(type(error), error, error.__traceback__)).splitlines():
            if self._file:
                self._record("ERROR", line)
            else:
                self.plain(one_line(line))

    def _print(self, text):
        try:
            try:
                self.out.write(text)
            except UnicodeEncodeError:       # a terminal or a pipe that is not UTF-8
                self.out.write(text.encode("ascii", "backslashreplace").decode())
            self.out.flush()
        except ValueError:                   # the file object is closed
            self._give_up_console()
        except OSError as e:
            if e.errno in _GONE:
                self._give_up_console()
            elif not self._flush_at_exit:    # a full disk or pipe: the next line may get through
                self._flush_at_exit = True
                atexit.register(self._flush_console)

    def _flush_console(self):
        """What is still in the buffer after such an error; see _give_up_console()."""
        try:
            self.out.flush()
        except (OSError, ValueError):
            self._give_up_console()

    def _give_up_console(self):
        """Nobody reads it any more: from now on it is /dev/null. For the interpreter
        too, which flushes it at the end (an error there is a traceback and exit code
        120), and for the commands we start, also as stderr if that is the same pipe
        or terminal."""
        with contextlib.suppress(OSError, ValueError, AttributeError):      # no descriptor of its own
            fds = {self.out.fileno()}
            with contextlib.suppress(OSError):       # there may be no stderr
                if os.path.sameopenfile(self.out.fileno(), 2):
                    fds.add(2)
            null = os.open(os.devnull, os.O_WRONLY | os.O_CLOEXEC)
            try:
                for fd in fds:
                    os.dup2(null, fd)
            finally:
                os.close(null)

    def _append(self, line):
        with contextlib.suppress(OSError):      # e.g. a full disk: the run fails, or not, by itself
            self._file.write(line)

    def _record(self, level, message):
        line = "%s %-5s [iid=%s][%s] %s\n" % (
            datetime.datetime.now().isoformat(timespec="seconds"), level,
            self.iid if self.iid is not None else "-", self.stage, one_line(message))
        if self._file:
            self._append(line)
        else:
            self._pending.append(line)
