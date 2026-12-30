"""The host-side pipeline that run.sh used to implement, stage by stage:

    extract rootfs -> image id -> extract kernel -> architecture ->
    QEMU image -> network inference + check -> result -> mode (analyze/debug/run/boot)

The stage scripts themselves (extractor.py, getArch.py, makeImage.sh,
makeNetwork.py, ...) are still the existing ones; they are called with argument
lists (no shell) and their output goes to the same per-stage log files as before.
What changed is error handling: every failure has an exit code and a stage name,
a failed firmware does not stop the others, and whatever the exit path (error,
Ctrl-C, SIGTERM) the image's QEMU, mount, loop devices and TAP interfaces are
released.
"""

import contextlib
import fcntl
import hashlib
import itertools
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import time

from scripts import procgroup
from scripts.makeNetwork import EMULATION_FILE, HOSTFWD_FILE, runShWrapper
from scripts.procgroup import run_with_timeout

from . import extractuser, hostfwd, lockprune, procutil, slots
from .check import ENDED_EARLY
from .config import VALID_ARCHS
from .errors import ExitCode, FirmAEError
from .log import one_line
from .state import State

EXTRACT_TIMEOUT = 300       # seconds, as before
CAPTURE_TIMEOUT = 600       # helper scripts (database lookups, architecture detection)
RELEASE_TIMEOUT = 180       # cleanup of one image's resources
RELEASE_GRACE = 15          # SIGKILL this long after SIGINT
EXTRACT_GRACE = 30          # SIGKILL this long after SIGINT (was: no escalation)
LOG_TAIL_LINES = 20
LOG_TAIL_BYTES = 64 * 1024

# Upper bounds of the stages (seconds). Generous on purpose: they only turn a
# hang into an error. FIRMAE_TIMEOUT_<STAGE> (TAR2DB, IMAGE, NETWORK) overrides
# them; 0 means no limit.
TAR2DB_TIMEOUT = 3600
IMAGE_TIMEOUT = 3600
# makeNetwork.py tries every init candidate (scratch/<IID>/init) in turn, each
# with an initial emulation (TIMEOUT) and a check run (10 s + CHECK_TIMEOUT +
# cleanup); measured ~420 s for one candidate with TIMEOUT=CHECK_TIMEOUT=360.
NETWORK_BASE_TIMEOUT = 900
NETWORK_PER_INIT_MARGIN = 300
# The candidates are files the firmware brings along, so their number has no
# bound of its own (5,000 files named rcS: 59 days). Enough for 20 of them with the
# default TIMEOUT and CHECK_TIMEOUT; one is always given its full time.
NETWORK_MAX_TIMEOUT = 6 * 3600
INIT_LIST_BYTES = 1 << 20   # read at most this much of scratch/<IID>/init
STAGE_GRACE = 60            # SIGKILL this long after SIGINT: makeNetwork's cleanup trap needs time

# Hardware profile (firmae/hwprofile.py): informational only, never decides the
# outcome of a run. FIRMAE_HWPROFILE=0 switches it off; FIRMAE_TIMEOUT_HWPROFILE
# overrides the limit (0: none).
HWPROFILE_TIMEOUT = 300
HWPROFILE_GRACE = 10        # SIGKILL this long after SIGINT
HWPROFILE_JSON = "hw_profile.json"
HWPROFILE_LOG = "hwprofile.log"
HW_SERIAL_LOGS = ("qemu.initial.serial.log", "qemu.final.serial.log")
HWPROFILE_INNER_DEFAULT = 240   # --timeout of the CLI when the outer limit is "none"
HW_SUMMARY_MAX_BYTES = 8 << 20  # the CLI limits the profile to 2 MiB; this is only a read guard
# The summary line prints only these keys and values: the profile is written by
# a tool that read untrusted firmware, so nothing else from it reaches the terminal.
HW_KINDS = ("gpio", "watchdog", "nvram", "i2c", "spi", "led", "mtd", "uart", "wlan", "other")
HW_STATUSES = ("not-referenced", "referenced", "failing", "covered", "unsupported")
# what the one-line summary prints: also `mocked` (libhwmock, opt-in), which
# hwprofile emits only when a class is mocked. HW_STATUSES stays the base set
# that firmae/hwreport.py's STATUSES mirrors.
HW_SUMMARY_STATUSES = HW_STATUSES + ("mocked",)
HW_LOUD = ("unsupported", "failing")

LOCK_NAME = ".firmae.lock"  # in scratch/<IID>/; flock'ed while an image is processed
# scratch/.locks/<md5 of the firmware>.lock: flock'ed before the first stage.
# The image id is only known after `extractor.py -nk` (which already writes
# images/<IID>.tar.gz), so it cannot guard that step. The md5 is the key the
# database maps to the image id (util.py get_iid), so two runs that would get
# the same IID always contend for the same firmware lock.
FIRMWARE_LOCK_DIR = ".locks"
# The firmware lock files may be removed by lockprune.py (only while it holds
# the flock); a run that locked a file that was removed or replaced at that
# moment starts over this many times before it gives up.
LOCK_REVALIDATE_TRIES = 5
# lockprune.py also holds the flock of a firmware lock file for a moment (while
# it checks and removes an unused one): a run whose flock lands then would be
# skipped as BUSY although no run has the firmware. So a busy firmware lock is
# tried again up to BUSY_RETRIES times, BUSY_RETRY_DELAY seconds apart, before
# BUSY is reported: a lock that another run holds all along is BUSY at most
# BUSY_RETRIES * BUSY_RETRY_DELAY (0.1 s) later than without the retries.
BUSY_RETRIES = 5
BUSY_RETRY_DELAY = 0.02
# drop_leftover_rules (firmae.config), run for another image with the same guest
# address, holds the image lock while it looks for our processes (measured: 25 to
# 40 ms, longer on a busy host): 0.5 s before BUSY is reported.
IMAGE_BUSY_RETRIES = 25

# Whose outputs scratch/<IID>/ and images/<IID>.* are: the md5 of the firmware. The
# image id alone does not say it: a recreated or another database gives the same
# number to another firmware.
OWNER_NAME = "firmware.md5"     # in scratch/<IID>/
OWNER_SUFFIX = ".md5"           # images/<IID>.md5
NOBODY = "-"                    # instead of the md5 while files are being set aside
PUBLISHED_SUFFIXES = (".tar.gz", ".kernel")
# What makeNetwork.py and check.py find out about an image. It must not outlive the
# image: a rebuild that finds no network writes none of it again. result first: if
# the rebuild fails, check mode must not take the old "true".
FINDINGS = ("result", "web", "ping", "ip", "ip_num", "isDhcp", HOSTFWD_FILE, "run.sh", EMULATION_FILE)
HASH_BLOCK = 1 << 20


def firmware_digest(path):
    """md5 of the file's content, read in blocks (firmware can be large)."""
    try:                         # an identity key, not a security measure (FIPS hosts)
        h = hashlib.md5(usedforsecurity=False)
    except TypeError:            # Python < 3.9
        h = hashlib.md5()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(HASH_BLOCK), b""):
            h.update(block)
    return h.hexdigest()


def image_name(path):
    """The name of a firmware in scratch/<IID>/name. bash: `basename ${INFILE%.*}` --
    strip from the LAST dot of the whole path"""
    return os.path.basename(path[:path.rfind(".")] if "." in path else path)


def _name_key(name):
    """To compare names that different versions wrote: one_line() turns a tab into a
    space and e.g. a no-break space into "?", older versions kept them, and
    State.read() strips both at the ends."""
    return re.sub(r"[\s?]+", "", one_line(name))


def _there(name, dir_fd):
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


@contextlib.contextmanager
def _directory(path, flags=0, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | flags, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


MAX_STAGE_TIMEOUT = 7 * 24 * 3600   # upper bound of FIRMAE_TIMEOUT_* (seconds)


def stage_timeout(stage, default):
    """default, or FIRMAE_TIMEOUT_<STAGE> when set to a non-negative integer (0: none).
    Anything else (also a number with more than 12 significant digits, which
    int() may refuse) is "not set"; larger values than a week are cut to a week."""
    value = os.environ.get("FIRMAE_TIMEOUT_%s" % stage.upper(), "").strip()
    if value.isascii() and value.isdigit():
        digits = value.lstrip("0")
        if len(digits) > 12:
            return default
        return min(int(digits or "0"), MAX_STAGE_TIMEOUT) or None
    return default


class Pipeline:
    def __init__(self, cfg, option, brand, reporter):
        self.cfg = cfg
        self.option = option            # check | analyze | run | debug | boot
        self.brand = brand
        self.say = reporter
        self.iid = None
        self.state = None
        self._lock_fd = None             # scratch/<IID>/.firmae.lock
        self._fw_lock_fd = None          # scratch/.locks/<md5>.lock
        self._slot_fd = None             # scratch/.slots/slot-<i>.lock (FIRMAE_MAX_PARALLEL)
        self._hw_ran = False             # the profile was (re)written in this run
        self._hw_static_ok = False       # the static step of this run exited 0
        self._hw_dyn_pending = False     # the network step failed: dynamic step after the release

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _flock(path, what, dir_fd=None):
        """Open `path` (never through a symlink) and flock it without waiting.
        The kernel drops the lock when we die (no stale lock files); the fd is
        not inherited by the stages. Returns the fd; raises BUSY when another
        process holds it.

        With dir_fd (the firmware lock, whose file lockprune.py may remove
        while it holds the flock): after our flock the name must still point
        to the file we locked. If the file was unlinked or replaced in
        between, our flock guards nothing -- close it and lock the current file.
        A busy lock is tried again (BUSY_RETRIES, without dir_fd
        IMAGE_BUSY_RETRIES; one budget for the whole call) before BUSY is raised."""
        name = os.path.basename(path) if dir_fd is not None else path
        busy_retries = BUSY_RETRIES if dir_fd is not None else IMAGE_BUSY_RETRIES
        for _ in range(LOCK_REVALIDATE_TRIES):
            fd, busy_retries = Pipeline._flock_once(path, name, what, dir_fd, busy_retries)
            try:
                if dir_fd is None or Pipeline._still_linked(fd, path, name, dir_fd):
                    info = os.fstat(fd)
                    # Never truncate a special file or a second name for other data.
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
                        raise FirmAEError("lock", ExitCode.INTERNAL,
                                          "unsafe lock file %s" % path)
                    break
            except OSError as e:
                os.close(fd)
                raise FirmAEError("lock", ExitCode.INTERNAL, "cannot check lock file %s: %s" % (path, e))
            except BaseException:
                os.close(fd)
                raise
            os.close(fd)
        else:
            raise FirmAEError("lock", ExitCode.INTERNAL,
                              "lock file %s was replaced %d times while it was being locked; giving up"
                              % (path, LOCK_REVALIDATE_TRIES))
        try:                     # informational only: who holds it
            os.ftruncate(fd, 0)
            os.pwrite(fd, ("%d\n" % os.getpid()).encode(), 0)
        except OSError:
            pass
        return fd

    @staticmethod
    def _flock_once(path, name, what, dir_fd, busy_retries=0):
        """Open `name` and flock it without waiting. Busy: the flock (same fd)
        is tried again up to `busy_retries` times, BUSY_RETRY_DELAY apart;
        still busy then: BUSY. Returns (fd, busy retries left)."""
        try:
            flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            fd = os.open(name, flags, 0o644, dir_fd=dir_fd)
        except OSError as e:
            raise FirmAEError("lock", ExitCode.INTERNAL, "cannot open lock file %s: %s" % (path, e))
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return fd, busy_retries
                except BlockingIOError:
                    if busy_retries <= 0:
                        raise
                busy_retries -= 1
                time.sleep(BUSY_RETRY_DELAY)
        except OSError as e:
            holder = ""
            try:
                holder = os.pread(fd, 32, 0).decode(errors="replace").strip()
            except OSError:
                pass
            os.close(fd)
            if isinstance(e, BlockingIOError):
                raise FirmAEError("lock", ExitCode.BUSY,
                                  "%s is being processed by another FirmAE run%s "
                                  "(lock %s); skipping this firmware" %
                                  (what, " (pid %s)" % holder if holder.isdigit() else "", path))
            raise FirmAEError("lock", ExitCode.INTERNAL, "cannot lock %s: %s" % (path, e))
        except BaseException:            # e.g. Ctrl-C during a retry's sleep
            os.close(fd)
            raise

    @staticmethod
    def _still_linked(fd, path, name, dir_fd):
        """True if `name` in dir_fd is still the file `fd` is open on (lstat:
        a symlink put in its place is a different file)."""
        try:
            mine = os.fstat(fd)
            current = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return (mine.st_dev, mine.st_ino) == (current.st_dev, current.st_ino)

    def _acquire_firmware_lock(self, infile, digest):
        """flock scratch/.locks/<md5>.lock before the first stage: a second run
        of the same firmware must not run even `extractor.py -nk` (it rewrites
        images/<IID>.tar.gz while the first run uses it). An existing .locks
        that is not ours or that group/others can write is refused
        (slots.unsafe_dir); one created here (0o755 & ~umask) always passes."""
        locks = os.path.join(self.cfg.SCRATCH_DIR, FIRMWARE_LOCK_DIR)
        path = os.path.join(locks, digest + ".lock")
        self._prune_locks(locks)
        try:
            os.makedirs(locks, mode=0o755, exist_ok=True)
            # O_NOFOLLOW on the directory too: a symlinked .locks must not make
            # root create files elsewhere
            dfd = os.open(locks, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as e:
            raise FirmAEError("lock", ExitCode.INTERNAL, "cannot open lock directory %s: %s" % (locks, e))
        try:
            reason = slots.unsafe_dir(dfd, slots.shown_dir(self.cfg.SCRATCH_DIR, FIRMWARE_LOCK_DIR))
            if reason is not None:
                raise FirmAEError("lock", ExitCode.INTERNAL,
                                  "lock directory %s; refusing to use it (fix it, or remove it "
                                  "while no FirmAE run is active)" % reason)
            self._fw_lock_fd = self._flock(path, "firmware %s" % infile, dir_fd=dfd)
        finally:
            os.close(dfd)

    def _prune_locks(self, locks):
        """FIRMAE_LOCK_PRUNE_DAYS=N (opt-in; unset: never): remove the firmware
        lock files nobody holds that were last used N days ago or earlier
        (firmae/lockprune.py). Housekeeping only: a failure is logged, the run goes on."""
        try:
            days = lockprune.prune_days()
        except ValueError as e:          # __main__ refuses it up front; direct callers get it here
            raise FirmAEError("lock", ExitCode.USAGE, str(e))
        if days is None:
            return
        try:
            removed, scanned = lockprune.prune(locks, days * lockprune.DAY)
        except OSError as e:
            self.say.debug("lock pruning skipped: %s" % e)
            return
        self.say.debug("pruned %d of %d firmware lock files (FIRMAE_LOCK_PRUNE_DAYS=%d)"
                       % (removed, scanned, days))

    def _acquire_slot(self):
        """FIRMAE_MAX_PARALLEL=N (opt-in; unset: returns at once, creates
        nothing): hold one of N global slots (firmae/slots.py) until the end
        of this firmware. Taken after the firmware lock -- a second run of the
        same firmware fails with BUSY at once instead of waiting -- and given
        back in _release_lock, after release_emulation (what that does and
        does not guarantee, e.g. after a SIGKILL: firmae/slots.py)."""
        try:
            n = slots.max_parallel()
            timeout = slots.slot_timeout()
        except ValueError as e:          # __main__ refuses it up front; direct callers get it here
            raise FirmAEError("slot", ExitCode.USAGE, str(e))
        if n is None:
            return
        t0 = time.monotonic()
        waited = False

        def notify(elapsed):
            nonlocal waited
            if not waited:
                self.say.info("waiting for a free slot (FIRMAE_MAX_PARALLEL=%d)" % n, "slot")
            else:
                # No IID yet: Reporter buffers log entries until bind().
                # Keep only the start and total duration, even for an endless wait.
                self.say.plain("[*] still waiting for a free slot (FIRMAE_MAX_PARALLEL=%d, %ds so far)"
                               % (n, elapsed))
            waited = True
        try:
            self._slot_fd = slots.acquire(self.cfg.SCRATCH_DIR, n, timeout, notify=notify)
        except slots.SlotBusy:
            raise FirmAEError("slot", ExitCode.BUSY, "no free slot (FIRMAE_MAX_PARALLEL=%d) after %ds; "
                              "skipping this firmware" % (n, timeout))
        except slots.SlotError as e:
            raise FirmAEError("slot", ExitCode.INTERNAL, str(e))
        if waited:
            self.say.info("got a free slot after %ds (FIRMAE_MAX_PARALLEL=%d)"
                          % (round(time.monotonic() - t0), n), "slot")
        else:
            self.say.debug("got a free slot without waiting (FIRMAE_MAX_PARALLEL=%d)" % n)

    def _acquire_lock(self, workdir, iid):
        """flock scratch/<IID>/.firmae.lock. Kept besides the firmware lock: it
        is what anything else that works on scratch/<IID> can take, and it costs
        nothing. Every FirmAE run of this IID holds the firmware lock first (same
        md5), so between FirmAE runs with the same database this one is never the
        one that is busy."""
        self._lock_fd = self._flock(os.path.join(workdir, LOCK_NAME), "image %s" % iid)

    def _release_lock(self):
        # the slot (if any) goes with the locks: only after release_emulation
        for name in ("_slot_fd", "_lock_fd", "_fw_lock_fd"):
            fd = getattr(self, name)
            if fd is not None:
                os.close(fd)                 # closing the only fd drops the flock
                setattr(self, name, None)

    def _network_timeout(self):
        """Bound for makeNetwork.py: base + per init candidate (see NETWORK_BASE_TIMEOUT)."""
        try:
            with open(self.state.path("init"), "rb") as f:
                # same count as makeNetwork's read().split("\n")[:-1]
                candidates = f.read(INIT_LIST_BYTES).count(b"\n")
        except OSError:
            candidates = 0
        per_init = self.cfg.TIMEOUT + self.cfg.CHECK_TIMEOUT + NETWORK_PER_INIT_MARGIN
        wanted = NETWORK_BASE_TIMEOUT + max(1, candidates) * per_init
        bound = min(wanted, max(NETWORK_MAX_TIMEOUT, NETWORK_BASE_TIMEOUT + per_init))
        limit = stage_timeout("network", bound)
        if bound < wanted and limit == bound:
            self.say.info("%d init candidates: not all may be tried within %d s "
                          "(FIRMAE_TIMEOUT_NETWORK changes the limit)" % (candidates, bound), "network")
        return limit

    def _bash_fn(self, name, *args):
        """Call a function of firmae.config (secure_workdir, release_emulation). In a
        session of its own: Ctrl-C at the terminal must not cut off the release. Nor
        must a message that nobody reads any more: SIGPIPE is ignored."""
        try:
            rc, timed_out = procgroup.run_with_timeout(
                ["bash", "-c", 'trap "" PIPE; source ./firmae.config && "$@"', "_", name] + [str(a) for a in args],
                RELEASE_TIMEOUT, grace=RELEASE_GRACE, cwd=self.cfg.root, env=self.cfg.env(),
                stdout=subprocess.DEVNULL)
        except OSError as e:
            self.say.error("cannot run %s: %s" % (name, e))
            return int(ExitCode.INTERNAL)
        if timed_out:
            self.say.error("%s timed out after %ds" % (name, RELEASE_TIMEOUT))
            return int(ExitCode.TIMEOUT)
        return rc

    def _capture(self, argv):
        """Run a helper script, return its stdout; stderr goes to the terminal."""
        try:
            res = subprocess.run(argv, cwd=self.cfg.root, env=self.cfg.env(),
                                 stdout=subprocess.PIPE, timeout=CAPTURE_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise FirmAEError("helper", ExitCode.TIMEOUT,
                              "%s timed out after %ds" % (os.path.basename(argv[0]), CAPTURE_TIMEOUT))
        return res.returncode, res.stdout.decode(errors="replace").strip()

    def _extract(self, flag, infile, brand_args):
        user = extractuser.requested_user()
        if user:
            return self._extract_as(user, flag, infile, brand_args)
        argv = (["./sources/extractor/extractor.py"] + brand_args +
                ["-sql", self.cfg.PSQL_IP, "-np", flag, infile, "images"])
        rc, timed_out = run_with_timeout(
            argv, EXTRACT_TIMEOUT, grace=EXTRACT_GRACE, cwd=self.cfg.root, env=self.cfg.env(),
            stdout=subprocess.DEVNULL)
        if timed_out:
            raise FirmAEError("extract", ExitCode.TIMEOUT,
                              "extractor.py (%s) timed out after %ds" % (flag, EXTRACT_TIMEOUT))
        if rc != 0:
            raise FirmAEError("extract", ExitCode.EXTRACTION,
                              "extractor.py (%s) failed with exit %d" % (flag, rc))

    @staticmethod
    def _worker_account(user, flag):
        """(ident, setpriv) for the unprivileged worker."""
        try:
            ident = extractuser.lookup(user)
            extractuser.require_root()
            return ident, extractuser.find_setpriv()
        except (extractuser.ExtractUserError, OSError) as e:
            raise FirmAEError("extract", ExitCode.EXTRACTION, "extractor.py (%s): %s" % (flag, e))

    @staticmethod
    def _check_unchanged(infile, digest):
        """The firmware lock and the mark are for the content read at the start, the
        image id is for what the file contains now: the wait for a slot can be long."""
        try:
            same = firmware_digest(infile) == digest
        except OSError as e:
            raise FirmAEError("extract", ExitCode.EXTRACTION, "cannot read firmware %s: %s" % (infile, e))
        if not same:
            raise FirmAEError("extract", ExitCode.EXTRACTION, "firmware %s changed meanwhile" % infile)

    def _register(self, infile, brand_args, digest):
        """The image id of the firmware, reserved in the database before the first
        extraction: _claim_image must look at the old outputs of that id first."""
        from scripts import util
        src = os.path.join(self.cfg.root, infile)
        brand = brand_args[1] if brand_args else extractuser.path_brand(src, self.cfg.root)
        try:
            return util.register_image(src, brand, self.cfg.PSQL_IP, digest=digest)
        except util.psycopg2.Error as e:
            raise FirmAEError("extract", ExitCode.DATABASE, "image database: %s" % e) from e
        except ValueError as e:                 # see _check_unchanged()
            raise FirmAEError("extract", ExitCode.EXTRACTION, "firmware %s: %s" % (infile, e))
        except OSError as e:
            raise FirmAEError("extract", ExitCode.EXTRACTION, "cannot read firmware %s: %s" % (infile, e))

    def _extract_as(self, user, flag, infile, brand_args):
        """extractor.py as the unprivileged FIRMAE_EXTRACT_USER (SECURITY.md S9;
        see firmae/extractuser.py). Same images/<IID>.tar.gz / .kernel and
        database rows as the root extraction; never falls back to root."""
        from scripts import util
        cfg = self.cfg
        src = os.path.join(cfg.root, infile)
        base = extractuser.base_dir()
        ident, setpriv = self._worker_account(user, flag)
        # All runs share the user's uid: one extraction at a time, and nothing of
        # an earlier one may still run (a process that left its process group).
        try:
            lock = extractuser.lock_runs(base)
        except extractuser.ExtractBusy as e:
            raise FirmAEError("extract", ExitCode.BUSY, "extractor.py (%s): %s" % (flag, e))
        except (extractuser.ExtractUserError, OSError) as e:
            raise FirmAEError("extract", ExitCode.EXTRACTION, "extractor.py (%s): %s" % (flag, e))
        try:
            self._stop_user_processes(ident, flag, "before")
            try:
                with extractuser.bounded_storage(base) as storage:
                    ws = extractuser.Workspace.create(storage, ident)
                    try:
                        self._extract_in(ws, ident, setpriv, flag, src, brand_args)
                    finally:
                        self._stop_user_processes(ident, flag, "after")
            except (extractuser.ExtractUserError, OSError) as e:
                raise FirmAEError("extract", ExitCode.EXTRACTION, "extractor.py (%s): %s" % (flag, e))
            except util.psycopg2.Error as e:
                raise FirmAEError("extract", ExitCode.DATABASE, "image database: %s" % e) from e
        finally:
            os.close(lock)

    def _stop_user_processes(self, ident, flag, when):
        try:
            left = extractuser.kill_user(ident.uid)
        except (extractuser.ExtractUserError, OSError) as e:
            raise FirmAEError("extract", ExitCode.EXTRACTION, "extractor.py (%s): %s" % (flag, e))
        if left:
            raise FirmAEError("extract", ExitCode.EXTRACTION,
                              "extractor.py (%s): %d process(es) of %s survive SIGKILL %s the extraction"
                              % (flag, len(left), ident.name, when))

    def _extract_in(self, ws, ident, setpriv, flag, src, brand_args):
        from scripts import util
        cfg = self.cfg
        images = os.path.join(cfg.root, "images")
        try:
            memory = extractuser.memory_limit_mib()
            fw = ws.stage_firmware(src)
            script = ws.stage_script(os.path.join(cfg.root, "sources", "extractor", "extractor.py"))
            brand = brand_args[1] if brand_args else extractuser.path_brand(src, cfg.root)
            iid = util.register_image(fw, brand, cfg.PSQL_IP)
            if self.iid is not None and iid != self.iid:     # we hold the lock of self.iid only
                raise extractuser.ExtractUserError("the firmware file or the database changed meanwhile")
            name = extractuser.expected_name(iid, flag)
            done, present = ws.write_done_list(images, name)
            version_file = ws.prepare_version_file() if flag == "-nf" else None
        except (extractuser.ExtractUserError, OSError) as e:
            raise FirmAEError("extract", ExitCode.EXTRACTION,
                              "extractor.py (%s): cannot prepare %s: %s" % (flag, ws.path, e))
        env = extractuser.child_env(cfg.env(), ws, ident)
        python = shutil.which("python3", path=cfg.env().get("PATH")) or "python3"
        metadata_args = ["--version-file", version_file] if version_file else []
        argv = extractuser.command(setpriv, ident, [python, script, "--image-id", iid] + metadata_args +
                                   ["--memory-mib", str(memory), "-np", flag, "--done-list", done, fw, ws.out],
                                   pidns=extractuser.pid_namespace_prefix())
        self.say.debug("extract (%s) as %s: %s" % (flag, ident.name, " ".join(argv)))
        # A helper must not inherit a writable host log file outside its quota.
        worker_log = os.path.join(ws.path, "worker.stderr")
        with open(worker_log, "xb") as err:
            rc, timed_out = run_with_timeout(
                argv, EXTRACT_TIMEOUT, grace=EXTRACT_GRACE, cwd=ws.tmp, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err)
        if rc or timed_out:
            self._show_tail(worker_log)
        if timed_out:
            raise FirmAEError("extract", ExitCode.TIMEOUT,
                              "extractor.py (%s) timed out after %ds" % (flag, EXTRACT_TIMEOUT))
        if rc == extractuser.EXIT_MEMORY:
            message = ("extractor.py (%s) reached the memory limit of %d MiB per process and found nothing; "
                       "%s raises it" % (flag, memory, extractuser.ENV_MEM))
            if flag == "-nf":           # an image without the firmware's kernel is still built
                self.say.info(message + " (continuing without the kernel)", "extract")
                return
            raise FirmAEError("extract", ExitCode.EXTRACTION, message)
        if rc != 0:
            raise FirmAEError("extract", ExitCode.EXTRACTION,
                              "extractor.py (%s) failed with exit %d" % (flag, rc))
        # nothing of the user may still write into W/out while root reads it
        self._stop_user_processes(ident, flag, "after")
        try:
            if version_file and not present:
                with open(version_file, "rb") as f:
                    data = f.read(4097)
                if len(data) > 4096 or b"\x00" in data:
                    raise extractuser.ExtractUserError("invalid kernel version")
                if data:
                    # Save the description first so a retry after publication
                    # can repair the completion flag without rescanning the kernel.
                    util.record_extraction(iid, cfg.PSQL_IP, version=data.decode("utf-8", "replace"))
            published = extractuser.collect(ws.out, images, ident.uid, [name])
            if published or present:
                util.record_extraction(iid, cfg.PSQL_IP, completed=flag)
        except (extractuser.ExtractUserError, OSError) as e:
            raise FirmAEError("extract", ExitCode.EXTRACTION,
                              "extractor.py (%s) output refused: %s" % (flag, e))

    def _show_tail(self, logpath):
        try:
            with open(logpath, "rb") as f:
                end = f.seek(0, os.SEEK_END)
                f.seek(max(0, end - LOG_TAIL_BYTES))
                tail = f.read(LOG_TAIL_BYTES).decode(errors="replace")
            for line in tail.splitlines()[-LOG_TAIL_LINES:]:
                self.say.plain(one_line(line))      # may quote the firmware
        except OSError:
            pass

    def _step(self, stage, argv, logname, code, env=None, timeout=None):
        """Run one stage with stdout+stderr in scratch/<IID>/<logname>; on failure
        show the log tail and raise. After `timeout` seconds the stage's whole
        process group is stopped (SIGINT, SIGKILL STAGE_GRACE later)."""
        logpath = self.state.path(logname)
        name = os.path.basename(argv[2] if argv[0] == "python3" and len(argv) > 2 else argv[0])
        self.say.debug("%s: %s -> %s" % (stage, " ".join(argv), logname))
        with open(logpath, "w") as log:
            rc, timed_out = run_with_timeout(argv, timeout, grace=STAGE_GRACE, cwd=self.cfg.root,
                                             env=env or self.cfg.env(),
                                             stdout=log, stderr=subprocess.STDOUT)
        if timed_out:
            self.say.error("%s timed out after %ds; last lines of %s:" % (name, timeout, logpath), stage)
            self._show_tail(logpath)
            raise FirmAEError(stage, ExitCode.TIMEOUT, "%s timed out after %ds" % (name, timeout))
        if rc != 0:
            self.say.error("%s failed (exit %d); last lines of %s:" % (os.path.basename(argv[0]), rc, logpath), stage)
            self._show_tail(logpath)
            raise FirmAEError(stage, code, "%s failed with exit %d" % (os.path.basename(argv[0]), rc))

    # ----------------------------------------------- whose outputs an image id has

    def _claim_image(self, iid, digest, name, registered):
        """Take over scratch/<iid>: lock it, free what an earlier run left running
        or mounted, and set the outputs of another firmware aside. Returns True when
        there were some."""
        if not (iid.isascii() and iid.isdigit()):    # str.isdigit() also accepts e.g. "²"
            raise FirmAEError("extract", ExitCode.IMAGE_ID, "extractor.py failed!")
        self.iid = iid
        # The firmware lock already excludes other FirmAE runs of this image;
        # the image lock is taken before scratch/<IID> is used.
        workdir = self.cfg.scratch(iid)
        os.makedirs(workdir, exist_ok=True)
        if self._bash_fn("secure_workdir", workdir) != 0:
            # e.g. scratch/<IID> is a symlink: nothing may be written through it
            raise FirmAEError("lock", ExitCode.INTERNAL, "cannot secure %s (see above)" % workdir)
        self._acquire_lock(workdir, iid)
        # A previous run killed with SIGKILL dropped its locks but may have left
        # its QEMU (own session), mount, loop devices or TAPs behind. With the
        # locks held, whatever is left of this image is stale: free it once.
        self._bash_fn("release_emulation", iid)
        try:
            with self._claimed_dirs(iid) as (scratch, work, images):
                foreign = not self._outputs_are_ours(iid, digest, name, registered, work, images)
                if foreign:
                    self._set_aside(iid, scratch, work, images)
                self._write_owner(work, OWNER_NAME, digest)
                self._mark_images(images, iid, digest)
        except (OSError, subprocess.SubprocessError) as e:
            raise FirmAEError("extract", ExitCode.INTERNAL,
                              "cannot take over the old files of image id %s: %s" % (iid, e))
        return foreign

    @contextlib.contextmanager
    def _images_dir(self):
        """A descriptor of images/, or None as long as there is none."""
        try:
            fd = os.open(os.path.join(self.cfg.root, "images"), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except FileNotFoundError:
            fd = None
        try:
            yield fd
        finally:
            if fd is not None:
                os.close(fd)

    @contextlib.contextmanager
    def _claimed_dirs(self, iid):
        """Descriptors of scratch/, scratch/<iid> and images/. The old files are looked
        at and moved only through these: a container can write in scratch/ and put a
        link in the place of scratch/<iid> at any time. scratch/ and images/ themselves
        are mount points there; here they may be links, e.g. to another disk."""
        with _directory(self.cfg.SCRATCH_DIR) as scratch, \
                _directory(iid, os.O_NOFOLLOW, scratch) as work, self._images_dir() as images:
            if not self._still_linked(self._lock_fd, "", LOCK_NAME, work):
                raise FirmAEError("lock", ExitCode.INTERNAL,
                                  "scratch/%s is not the directory that was locked a moment ago" % iid)
            yield scratch, work, images

    @staticmethod
    def _owner(dir_fd, name):
        """The md5 of the firmware in a mark, or NOBODY. None: there is no mark, or a
        damaged one (a crash, a full disk), which says nothing about the files."""
        if dir_fd is None:
            return None
        data = (hostfwd.read_regular_file(name, 64, dir_fd=dir_fd) or b"").decode("ascii", "replace").strip()
        return data if data == NOBODY or re.fullmatch("[0-9a-f]{32}", data) else None

    def _outputs_are_ours(self, iid, digest, name, registered, work, images):
        """False when scratch/<iid> or images/<iid>.* were made from another firmware."""
        owners = {self._owner(work, OWNER_NAME), self._owner(images, iid + OWNER_SUFFIX)} - {None}
        if owners:
            return owners == {digest}

        def note(what):
            return (hostfwd.read_regular_file(what, 4096, dir_fd=work) or b"").decode("utf-8", "replace").strip()
        if not (images is not None and any(_there(iid + s, images) for s in PUBLISHED_SUFFIXES)
                or any(_there(n, work) for n in ("image.raw", "run.sh", "web"))
                or "true" in note("result").lower()):
            return True
        # Made before the owner was recorded: keep it when all we know agrees. The
        # name is the firmware file's, now or when it was registered; the database that
        # gave the id must also have seen the extraction (a new one has only just
        # registered the firmware).
        from scripts import util
        recorded = _name_key(note("name"))
        try:
            if recorded and recorded != _name_key(name):
                first = util.image_filename(iid, self.cfg.PSQL_IP)
                if first is None or recorded != _name_key(image_name(first)):
                    return False
            # not registered: extractor.py itself recorded the extraction a moment ago
            return not registered or util.rootfs_extracted(iid, self.cfg.PSQL_IP)
        except util.psycopg2.Error as e:
            raise FirmAEError("extract", ExitCode.DATABASE, "image database: %s" % e) from e

    def _still_used(self, iid):
        """What release_emulation could not free of scratch/<iid>, or None."""
        workdir = self.cfg.scratch(iid)
        root = os.path.realpath(workdir)
        with open("/proc/self/mountinfo", errors="surrogateescape") as f:
            for line in f:
                point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), line.split(" ", 5)[4])
                if (point + "/").startswith(root + "/"):
                    return "%s is mounted" % point
        if procutil.qemu_pids(self.cfg.SCRATCH_DIR, iid):
            return "its QEMU is running"
        image = os.path.join(workdir, "image.raw")
        if os.path.exists(image) and subprocess.run(["losetup", "-j", image], stdout=subprocess.PIPE,
                                                    timeout=CAPTURE_TIMEOUT).stdout.strip():
            return "image.raw has a loop device"
        return None

    def _set_aside(self, iid, scratch, work, images):
        """Move what another firmware left to scratch/<iid>.replaced-<time>/ and
        images/<iid>.replaced-<time>.*: nobody may be able to make it again. Only
        image.raw and the copy of the tarball are removed, and only if the tarball
        that both are made from is certainly the same firmware's and stays. The image
        lock is held and release_emulation has run."""
        used = self._still_used(iid)
        if used is not None:
            raise FirmAEError("extract", ExitCode.INTERNAL,
                              "scratch/%s is not from this firmware and cannot be set aside: %s" % (iid, used))
        owner = self._owner(work, OWNER_NAME)
        published = [s for s in PUBLISHED_SUFFIXES + (OWNER_SUFFIX,)
                     if images is not None and _there(iid + s, images)]
        copies = ()
        if ".tar.gz" in published and owner not in (None, NOBODY) and owner == self._owner(images, iid + OWNER_SUFFIX):
            copies = ("image.raw", iid + ".tar.gz")
        names = self._old_names(work)
        for n in itertools.count(1):
            new = "%s.replaced-%s%s" % (iid, time.strftime("%Y%m%d-%H%M%S"), "-%d" % n if n > 1 else "")
            if not (_there(new, scratch) or any(_there(new + s, images) for s in published)):
                break
        places = ["scratch/%s"] * bool(names) + ["images/%s.*"] * bool(published)
        rebuild = ""
        if "image.raw" in copies and "image.raw" in names:
            rebuild = " (without the disk image image.raw: it is built again from the tarball when it is needed)"
        started = False
        try:
            # These are a few quick steps: a signal waits, nothing is left half-way.
            with procgroup.signals_held(), contextlib.ExitStack() as stack:
                aside = None
                try:
                    if names:
                        os.mkdir(new, 0o755, dir_fd=scratch)
                        aside = stack.enter_context(_directory(new, os.O_NOFOLLOW, scratch))
                        info = os.fstat(work)
                        with contextlib.suppress(OSError):       # secure_workdir gave the user scratch/<iid>
                            os.fchown(aside, info.st_uid, info.st_gid)
                        if owner not in (None, NOBODY):
                            self._write_owner(aside, OWNER_NAME, owner)
                    # from here on they are nobody's until all of them are gone, also after a kill -9
                    self._write_owner(work, OWNER_NAME, NOBODY)
                except BaseException:        # e.g. a full disk: they are still their owner's, as before
                    with contextlib.suppress(OSError):
                        if aside is not None:
                            os.unlink(OWNER_NAME, dir_fd=aside)
                    with contextlib.suppress(OSError):
                        os.rmdir(new, dir_fd=scratch)
                    raise
                started = True
                for name in self._old_names(work) if names else ():
                    if name in copies:
                        with contextlib.suppress(IsADirectoryError):
                            os.unlink(name, dir_fd=work)
                            continue
                    os.rename(name, name, src_dir_fd=work, dst_dir_fd=aside)
                for suffix in published:
                    os.rename(iid + suffix, new + suffix, src_dir_fd=images, dst_dir_fd=images)
        finally:
            if started and places:
                self.say.info("%s: not from this firmware (another or a recreated database?); set aside as %s%s, "
                              "building again" % (" and ".join(p % iid for p in places),
                                                  " and ".join(p % new for p in places), rebuild), "extract")

    @staticmethod
    def _old_names(work):
        return [n for n in os.listdir(work) if n not in (LOCK_NAME, OWNER_NAME)]

    def _mark_images(self, images, iid, digest):
        """images/<iid>.md5, once there is an output it can speak for."""
        if images is not None and any(_there(iid + s, images) for s in PUBLISHED_SUFFIXES):
            self._write_owner(images, iid + OWNER_SUFFIX, digest)

    @staticmethod
    def _write_owner(dir_fd, name, digest):
        """Never half-written (also not after a power failure), never through a symlink."""
        data = digest.encode() + b"\n"
        if hostfwd.read_regular_file(name, 64, dir_fd=dir_fd) == data:
            return
        extra = ".%s" % secrets.token_hex(8)     # whatever an earlier run or a container left is not in the way
        fd = os.open(name + extra, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o644, dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.replace(name + extra, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except IsADirectoryError:
                os.rename(name, name + extra + ".old", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.replace(name + extra, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(name + extra, dir_fd=dir_fd)
            raise

    # ------------------------------------------------------- hardware profile

    @staticmethod
    def _hwprofile_enabled():
        return os.environ.get("FIRMAE_HWPROFILE", "").strip() != "0"

    def _hwprofile_step(self, stage, head_args, tail_args=(), append=False):
        """Run `python3 -m firmae.hwprofile` for scratch/<IID>/hw_profile.json,
        output in scratch/<IID>/hwprofile.log. Informational: a failure, a
        timeout or a missing module is reported as one line and never raised.
        Only Exception is caught -- KeyboardInterrupt and SystemExit (SIGTERM)
        pass through, and run_with_timeout stops the process group first."""
        limit = stage_timeout("hwprofile", HWPROFILE_TIMEOUT)
        argv = ["python3", "-m", "firmae.hwprofile"] + head_args
        argv += ["--out", self.state.path(HWPROFILE_JSON)] + list(tail_args)
        # the CLI's own budget is 80% of the outer limit, so it can still write a
        # partial profile before it is stopped; no outer limit: never unbounded
        inner = max(1, limit * 8 // 10) if limit is not None else HWPROFILE_INNER_DEFAULT
        argv += ["--timeout", str(inner)]
        self.say.debug("%s: %s -> %s" % (stage, " ".join(argv), HWPROFILE_LOG))
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | (os.O_APPEND if append else os.O_TRUNC)
        try:
            with os.fdopen(os.open(self.state.path(HWPROFILE_LOG), flags, 0o644), "w") as log:
                rc, timed_out = run_with_timeout(argv, limit, grace=HWPROFILE_GRACE, cwd=self.cfg.root,
                                                 env=self.cfg.env(), stdout=log, stderr=subprocess.STDOUT)
        except Exception as e:
            self.say.info("hardware profile (%s) not done: %s (continuing; see %s)" %
                          (stage, e, HWPROFILE_LOG), stage)
            return False
        if timed_out:
            self.say.info("hardware profile (%s) timed out after %ds (continuing; see %s)" %
                          (stage, limit, HWPROFILE_LOG), stage)
            return False
        if rc != 0:
            self.say.info("hardware profile (%s) failed with exit %d (continuing; see %s)" %
                          (stage, rc, HWPROFILE_LOG), stage)
            return False
        return True

    def _hwprofile_static(self, tarball):
        if not self._hwprofile_enabled():
            return
        # A profile of an earlier run must not pass for this run's: remove it
        # (the file or symlink itself, never what it points to) before the
        # static step; if that step fails there is nothing to update or summarise.
        path = self.state.path(HWPROFILE_JSON)
        try:
            mode = os.lstat(path).st_mode
            if stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                os.unlink(path)
        except OSError:
            pass
        self._hw_static_ok = self._hwprofile_step("hwprofile", ["--tar", tarball])
        self._hw_ran = self._hw_static_ok

    def _hwprofile_dynamic(self):
        if not self._hwprofile_enabled() or not self._hw_static_ok:
            return
        logs = [self.state.path(n) for n in HW_SERIAL_LOGS if os.path.isfile(self.state.path(n))]
        if not logs:
            self.say.debug("hwprofile-dynamic: no serial log, skipped")
            return
        if not os.path.isfile(self.state.path(HWPROFILE_JSON)):
            self.say.debug("hwprofile-dynamic: no static profile to update, skipped")
            return
        serial = []
        for path in logs:
            serial += ["--serial-log", path]
        self._hwprofile_step("hwprofile-dynamic", ["--update"], serial, append=True)

    def _hw_summary(self):
        """One line for the user from the profile, if this run wrote one. Never raises."""
        if not self._hw_ran or self.state is None:
            return
        try:
            line = self._hw_summary_line()
        except Exception:
            line = None
        if line:
            self.say.plain(line)

    def _hw_summary_line(self):
        path = self.state.path(HWPROFILE_JSON)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            return None
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return None
            raw = f.read(HW_SUMMARY_MAX_BYTES + 1)
        shown = os.path.relpath(path, self.cfg.root)
        if shown.startswith(os.pardir):
            shown = path
        # fixed text: nothing from the file reaches the terminal
        unreadable = "[hw] profil okunamadı (%s)" % shown
        if len(raw) > HW_SUMMARY_MAX_BYTES:
            return unreadable
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):      # UnicodeDecodeError is a ValueError
            return unreadable
        periph = data.get("peripherals") if isinstance(data, dict) else None
        if not isinstance(periph, dict):
            return unreadable
        found = []
        for kind in HW_KINDS:
            entry = periph.get(kind)
            status = entry.get("status") if isinstance(entry, dict) else None
            if isinstance(status, str) and status in HW_SUMMARY_STATUSES:
                found.append((kind, status))
        if not found:
            return None
        found.sort(key=lambda ks: ks[1] not in HW_LOUD)          # stable: loud ones first
        return "[hw] %s (%s)" % (" ".join("%s=%s" % ks for ks in found), shown)

    # ------------------------------------------------------------------- run

    def run_firmware(self, infile):
        """Process one firmware file. Returns an ExitCode. Raises only what ends the
        whole run: KeyboardInterrupt, or SystemExit (SIGTERM, SIGHUP)."""
        self.iid = None
        self.state = None
        self._hw_ran = False
        self._hw_static_ok = False
        self._hw_dyn_pending = False
        failed = False
        try:
            try:
                code = self._run(infile)
                self._hw_summary()
                return code
            except FirmAEError as e:
                self._reraise_stop(e)
                failed = True
                self.say.error(e.message, e.stage)
                if e.result_text is not None and self.state is not None:
                    self.state.write("result", e.result_text)
                if not self._hw_dyn_pending:
                    self._hw_summary()       # else: in `finally`, after the dynamic step
                return e.code
        except Exception as e:               # costs this firmware, not the rest of a directory
            self._reraise_stop(e)
            self.say.error("unexpected error: %s: %s" % (type(e).__name__, e), "internal")
            self.say.trace(e)
            return ExitCode.INTERNAL
        finally:
            # Only with the lock held: without it the image's QEMU, mount, loop
            # devices and TAPs may belong to another run that is still using them.
            try:
                if self.iid is not None and self._lock_fd is not None:
                    # QEMU, mount, loop devices, TAP/VLAN, /tmp sockets of this image only.
                    # A signal waits for it: the locks are given back next.
                    with procgroup.signals_held():
                        self._bash_fn("release_emulation", self.iid)
                    # The network step failed: its serial logs are the best evidence of
                    # what the firmware wanted. Run the dynamic step now -- after the
                    # release (QEMU is gone, the logs are final; release_emulation does
                    # not delete them), still under the image lock. Only on a FirmAEError:
                    # on Ctrl-C/SIGTERM nothing extra is done.
                    if failed and self._hw_dyn_pending:
                        self._hwprofile_dynamic()
                        self._hw_summary()
            finally:
                self._release_lock()     # after the release: nobody may start on half-freed resources
                self.say.close()

    def _reraise_stop(self, e):
        """Ctrl-C or SIGTERM and then an error while the stage was being stopped: the
        error must not hide the signal, or a directory run would go on."""
        stop = procgroup.stop_request(e)
        if stop is not None:
            self.say.error(e.message if isinstance(e, FirmAEError) else "%s: %s" % (type(e).__name__, e))
            raise stop

    def _run(self, infile):
        cfg, say = self.cfg, self.say
        say.info("%s emulation start!!!" % infile, "start")

        # The lock key; reading the file here also tells an unreadable firmware
        # apart from a database failure of util.py (which hashes it too).
        try:
            digest = firmware_digest(infile)
        except OSError as e:
            raise FirmAEError("start", ExitCode.EXTRACTION, "cannot read firmware %s: %s" % (infile, e))

        # before the brand lookup, which needs the database too: docker-helper.py
        # looks for this message in the second line of the log
        if os.environ.get("FIRMAE_DOCKER"):
            rc, why = self._capture(["./scripts/util.py", "check_connection", "_", cfg.PSQL_IP])
            if rc != 0:
                raise FirmAEError("start", ExitCode.DATABASE,
                                  "docker container failed to connect to the hosts' postgresql! "
                                  "Tried %s port %s: %s (settings: FIRMAE_DOCKER_DB_HOST, with Docker "
                                  "Desktop host.docker.internal; FIRMAE_DB_PORT; FIRMAE_DB_PASSWORD)"
                                  % (cfg.PSQL_IP, os.environ.get("FIRMAE_DB_PORT") or "5432",
                                     why or "no reason given"))

        brand = self.brand
        if brand == "auto":
            rc, brand = self._capture(["./scripts/util.py", "get_brand", infile, cfg.PSQL_IP])
            # rc != 0: the lookup failed (the firmware was readable a moment ago,
            # so most likely the database; util.py printed why); rc == 0 with ""
            # is "no brand known", which continues without -b as before
            if rc != 0:
                raise FirmAEError("start", ExitCode.DATABASE,
                                  "brand lookup failed (util.py get_brand exit %d; its error is shown above)" % rc)
        if brand == "auto":
            raise FirmAEError("start", ExitCode.USAGE, "Invalid brand %s" % infile)

        brand_args = ["-b", brand] if brand else []
        filename = one_line(image_name(infile))

        # -------- extract filesystem
        # Before the first stage that writes: a run that cannot get this lock
        # touches nothing (BUSY, no extractor, no release_emulation).
        self._acquire_firmware_lock(infile, digest)
        # FIRMAE_MAX_PARALLEL: may wait here, holding only the firmware lock
        self._acquire_slot()
        t_start = time.monotonic()
        user = extractuser.requested_user()
        if user:
            self._worker_account(user, "-nk")        # nothing is registered without one
            iid = self._register(infile, brand_args, digest)
            # before the worker runs: it skips an output that exists
            self._claim_image(iid, digest, image_name(infile), registered=True)
        else:
            self._check_unchanged(infile, digest)
        self._extract("-nk", infile, brand_args)
        if not user:
            rc, iid = self._capture(["./scripts/util.py", "get_iid", infile, cfg.PSQL_IP])
            if rc != 0:      # a database error is not "no image id"
                raise FirmAEError("extract", ExitCode.DATABASE,
                                  "image id lookup failed (util.py get_iid exit %d; its error is shown above)" % rc)
            self._check_unchanged(infile, digest)
            if self._claim_image(iid, digest, image_name(infile), registered=False):
                self._extract("-nk", infile, brand_args)

        # -------- extract kernel
        self._extract("-nf", infile, brand_args)
        with self._images_dir() as images:
            self._mark_images(images, iid, digest)

        self.state = st = State(cfg.scratch(iid))
        say.bind(iid, st.path("firmae.log"))
        st.write("name", filename)
        st.write("brand", brand)
        os.sync()

        # it can be missing: removed to save space, or by _set_aside() in a directory that was moved back
        have_disk = os.path.isfile(st.path("image.raw"))
        if self.option == "check" and st.exists("result"):
            if st.flag("result") and have_disk:
                # rewrite it unchanged: docker-helper.py only trusts a result
                # written after the run started (mtime), else this already
                # emulated image would be reported as failed
                with open(st.path("result"), "rb") as f:
                    previous = f.read()
                with open(st.path("result"), "wb") as f:
                    f.write(previous)
                return ExitCode.OK
            st.remove("result")

        tarball = os.path.join(cfg.root, "images", "%s.tar.gz" % iid)
        if not os.path.exists(tarball):
            raise FirmAEError("extract", ExitCode.EXTRACTION,
                              "Extracting root filesystem failed!", result_text="extraction fail")
        say.info("Extract done!!!", "extract")
        st.write_time("extract", time.monotonic() - t_start)

        # -------- architecture
        t_start = time.monotonic()
        rc, arch = self._capture(["./scripts/getArch.py", tarball, cfg.PSQL_IP])
        st.write("architecture", arch)
        if rc != 0 and arch:
            # detected, then failed: getArch.py records the result in the database last
            raise FirmAEError("arch", ExitCode.DATABASE,
                              "getArch.py found %s but failed with exit %d (database update?)" % (arch, rc))
        if rc != 0:
            raise FirmAEError("arch", ExitCode.ARCH, "getArch.py failed with exit %d" % rc,
                              result_text="get architecture fail")
        if os.path.exists(os.path.join(cfg.root, "images", "%s.kernel" % iid)):
            rc, _ = self._capture(["./scripts/inferKernel.py", iid])
            if rc != 0:
                say.error("inferKernel.py exit %d (continuing)" % rc, "arch")
        if not arch:
            raise FirmAEError("arch", ExitCode.ARCH, "Get architecture failed!",
                              result_text="get architecture fail")
        if arch not in VALID_ARCHS:
            raise FirmAEError("arch", ExitCode.ARCH, "Unknown architecture! - %s" % arch,
                              result_text="not valid architecture : %s" % arch)
        say.ok("get architecture done!!!", "arch")
        say.ok("Start emulation!!!", "emulate")
        say.plain("\n[IID] %s\n[%sMODE%s] %s" % (iid, "\033[33m" if say.color else "",
                                                 "\033[0m" if say.color else "", self.option))
        st.write_time("arch", time.monotonic() - t_start)

        # -------- QEMU image + network inference
        done = st.flag("web")
        if done and not have_disk:
            done = False
            say.info("scratch/%s/image.raw is missing: building the image again" % iid, "image")
        elif done and not self._emulation_is_current(iid):
            done = False
            say.info("scratch/%s was built by another FirmAE version (run.sh or %s): "
                     "building the image again" % (iid, EMULATION_FILE), "image")
        if not done:
            for name in FINDINGS + (ENDED_EARLY,):  # of an earlier run
                st.remove(name)
            self._hwprofile_static(tarball)         # informational; before the image is built
            t = time.monotonic()
            self._step("tar2db", ["python3", "-u", "./scripts/tar2db.py", "-i", iid, "-f",
                                  "./images/%s.tar.gz" % iid, "-h", cfg.PSQL_IP],
                       "tar2db.log", ExitCode.IMAGE, timeout=stage_timeout("tar2db", TAR2DB_TIMEOUT))
            st.write_time("tar", time.monotonic() - t)

            t = time.monotonic()
            self._step("image", ["./scripts/makeImage.sh", iid, arch, filename],
                       "makeImage.log", ExitCode.IMAGE, timeout=stage_timeout("image", IMAGE_TIMEOUT))
            st.write_time("image", time.monotonic() - t)

            t = time.monotonic()
            say.info("infer network start!!!", "network")
            self._hw_dyn_pending = True
            self._step("network", ["python3", "-u", "./scripts/makeNetwork.py", "-i", iid, "-q",
                                   "-o", "-a", arch],
                       "makeNetwork.log", ExitCode.NETWORK, timeout=self._network_timeout())
            st.write_time("network", time.monotonic() - t)
            self._hw_dyn_pending = False
            self._hwprofile_dynamic()              # informational; serial logs of the emulation
        else:
            say.info("%s already succeed emulation!!!" % infile, "network")
        # also for an image that is there already: the run that built it may have
        # ended right after the network step
        for mode in ("debug", "analyze", "boot"):
            with contextlib.suppress(FileExistsError):
                os.symlink("./run.sh", st.path("run_%s.sh" % mode))

        ip = ""
        ping = st.flag("ping")
        web = st.flag("web")
        if ping:
            ip = st.read("ip", "")
            say.ok("Network reachable on %s!" % ip, "result")
        if web:
            say.ok("Web service on %s" % ip, "result")
            st.write("result", "true")
        else:
            st.write("result", "false")

        # firmae/check.py: the emulation was gone before the web check ended
        early = "" if web else st.read(ENDED_EARLY, "")[:500]
        early = early and ": " + early

        if self.option == "check":
            if not web:
                raise FirmAEError("result", ExitCode.UNREACHABLE, "Web unreachable" + early)
            return self._finish()

        rc = self._run_mode(iid, arch, brand, ip, web, ping)
        if rc != 0:
            return ExitCode(rc) if rc in ExitCode._value2member_map_ else ExitCode.INTERNAL
        if (self.option == "analyze" and not web) or (self.option == "debug" and not ping):
            raise FirmAEError("result", ExitCode.UNREACHABLE,
                              ("Web unreachable" if self.option == "analyze" else "Network unreachable") + early)
        return self._finish()

    def _emulation_is_current(self, iid):
        """scratch/<IID>/ holds what this version's makeNetwork.py writes: the
        fixed run.sh wrapper and emulation.conf. A run.sh of upstream or of an
        older version is a complete script: it starts QEMU as root and opens
        network shells, so it must not be used."""
        wrapper = runShWrapper(int(iid)).encode()
        return (hostfwd.read_regular_file(self.state.path("run.sh"), len(wrapper) + 1) == wrapper
                and os.path.isfile(self.state.path(EMULATION_FILE)))

    def _finish(self):
        self.say.info("cleanup", "done")
        self.say.plain("======================================")
        return ExitCode.OK

    def _run_mode(self, iid, arch, brand, ip, web, ping):
        """analyze / debug / run / boot, kept as shell (scripts/run_mode.sh). debug,
        run and boot are interactive and terminal-bound: they run in our process
        group so Ctrl-C reaches them. analyze is not: it gets a session of its own,
        of which nothing is left when we return. It also gets SIGTERM when we die, and
        our image lock (as stdin): the image stays locked until its tools are gone."""
        t = time.monotonic()
        analyze = self.option == "analyze"
        proc = None
        try:
            with procgroup.signals_held():       # else a signal in here leaves a mode nobody stops
                proc = subprocess.Popen((["setpriv", "--pdeathsig", "TERM", "--"] if analyze else [])
                                        + ["bash", "scripts/run_mode.sh", self.option, iid, arch, brand, ip,
                                           "true" if web else "false", "true" if ping else "false",
                                           self.cfg.PSQL_IP],
                                        cwd=self.cfg.root, env=self.cfg.env(), start_new_session=analyze,
                                        stdin=self._lock_fd if analyze else None,
                                        preexec_fn=procgroup.unblock_signals)
            rc = proc.wait()
        except BaseException:
            # Ctrl-C normally reaches run_mode.sh itself (same process group); a
            # SIGTERM to us only does not -- stop it, then let the caller clean up
            if proc is not None:
                with procgroup.signals_held():
                    self._stop_mode(proc, analyze)
            raise
        finally:
            if analyze and proc is not None:
                with contextlib.suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
        if self.option == "analyze":
            self.state.write_time("analyze", time.monotonic() - t)
        return rc

    @staticmethod
    def _stop_mode(proc, analyze):
        procgroup.interrupted_wait(proc)
        proc.terminate()
        if not analyze:
            # bash runs its trap only after the foreground command (run.sh, debug.py)
            with contextlib.suppress(OSError):
                subprocess.run(["pkill", "-TERM", "-P", str(proc.pid)])
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            procgroup.reap(proc)
