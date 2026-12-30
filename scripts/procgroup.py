"""Run a command in its own process group and make sure the whole group is
gone when we return -- on normal exit, timeout, Ctrl-C or SIGTERM.

makeNetwork.py used to run the initial emulation as
    os.system("timeout --preserve-status --signal SIGINT T run.<arch>.sh ...")
os.system() ignores SIGINT while it waits, and `timeout` moves itself and QEMU
into a separate process group, so Ctrl-C on FirmAE never reached QEMU and a
killed FirmAE left QEMU running (measured in Phase 0, scenarios C and D).
There was also no SIGKILL fallback if the group ignored SIGINT.
"""

import contextlib
import os
import signal
import subprocess
import sys
import threading

KILL_WAIT = 30      # seconds a command gets to end after SIGKILL


def _stop_signals():
    return {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}


@contextlib.contextmanager
def signals_held():
    """SIGINT, SIGTERM and SIGHUP stay pending until the block has ended. One that
    arrived is delivered then: what its handler raises comes out of the `with`."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    early = None
    try:
        try:
            signal.pthread_sigmask(signal.SIG_BLOCK, _stop_signals())
        except BaseException as e:      # a handler ran in this call; the signals are held now
            early = e
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)
        if early is not None:
            raise early


def unblock_signals():
    """preexec_fn of a command started under signals_held(): it must not
    inherit the blocked signals, we stop it with them."""
    signal.pthread_sigmask(signal.SIG_UNBLOCK, _stop_signals())


def _signal_group(pgid, sig):
    try:
        os.killpg(pgid, sig)
        return True
    except ProcessLookupError:
        return False


def interrupted_wait(proc):
    """To call before proc.wait() when an exception of a signal handler may have come
    out of an earlier one: between two of its instructions that leaves the lock in proc
    taken, and every later wait() waits for it instead of the process. No other thread
    of ours uses proc."""
    proc._waitpid_lock = threading.Lock()


def reap(proc):
    """Wait for proc after its SIGKILL, for KILL_WAIT seconds: a process in an
    uninterruptible system call (a disk or an NFS server that does not answer)
    ends only when that returns, and our own signals may be blocked meanwhile.
    Then we go on without it: the caller cleans up and gives back its locks
    although that process may still have files of the image open."""
    try:
        proc.wait(timeout=KILL_WAIT)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            os.write(2, b"[-] process %d has not ended %d s after SIGKILL; going on without it\n"
                     % (proc.pid, KILL_WAIT))


def stop_group(proc, first=signal.SIGINT, grace=15):
    """Send `first` to proc's process group, SIGKILL it after `grace` seconds,
    and reap proc. Every process of the group gets the signals, so QEMU dies
    together with the shell script that started it. A signal to us meanwhile
    waits until the group is gone (but see reap()): the caller frees its locks
    next, and a shorter grace would cut off the cleanup of the stage (makeNetwork.py)."""
    pgid = proc.pid           # start_new_session=True: pgid == pid
    with signals_held():
        interrupted_wait(proc)
        try:
            _signal_group(pgid, first)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=grace)
        finally:
            _signal_group(pgid, signal.SIGKILL)   # also catches stragglers after proc exited
            reap(proc)


def run_with_timeout(argv, timeout, grace=15, timeout_signal=signal.SIGINT, **popen_kwargs):
    """Run argv in a new session/process group. Returns (returncode, timed_out);
    the returncode is None when it did not end even after SIGKILL (reap()).

    timeout: seconds; then the group gets `timeout_signal` (SIGINT, like the
    old `timeout --signal SIGINT`) and SIGKILL `grace` seconds later.
    Any exception while waiting (KeyboardInterrupt, SystemExit raised by a
    SIGTERM handler, ...) stops the group with SIGTERM before propagating.
    """
    proc = None
    try:
        with signals_held():          # else a signal in here leaves a command nobody stops
            proc = subprocess.Popen(argv, start_new_session=True, preexec_fn=unblock_signals,
                                    **popen_kwargs)
        try:
            rc = proc.wait(timeout=timeout)
            # a stage that exits normally must not leave helpers behind (an
            # orphaned QEMU holds image.raw locked); nothing to do if the group is empty
            _signal_group(proc.pid, signal.SIGKILL)
            return rc, False
        except subprocess.TimeoutExpired:
            stop_group(proc, timeout_signal, grace)
            return proc.returncode, True
    except BaseException:
        if proc is not None:
            stop_group(proc, signal.SIGTERM, grace)
        raise


def stop_request(exc):
    """The KeyboardInterrupt or SystemExit that `exc` is, or that was being
    handled when `exc` came up (a cleanup that failed); else None."""
    while exc is not None and not isinstance(exc, (KeyboardInterrupt, SystemExit)):
        exc = exc.__context__
    return exc


def raise_on_sigterm(note=""):
    """Turn SIGTERM and SIGHUP into SystemExit(128 + signal) so `finally`/except
    blocks run. Those blocks are not interrupted in turn: while the exception of
    one signal is on its way, a further SIGINT, SIGTERM or SIGHUP does nothing.
    `note` goes to stderr with the first one. A signal that is ignored (nohup)
    stays ignored."""
    def _handler(signum, frame):
        if stop_request(sys.exc_info()[1]) is not None:
            return
        if note:
            with contextlib.suppress(OSError):
                os.write(2, note.encode())
        raise KeyboardInterrupt if signum == signal.SIGINT else SystemExit(128 + signum)
    if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
        signal.signal(signal.SIGINT, _handler)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(sig) != signal.SIG_IGN:
            signal.signal(sig, _handler)
