"""scripts/procgroup.py: the initial emulation runs in its own process group
that is always gone when run_with_timeout() returns (REFACTORING_PLAN 3.x)."""

import os
import signal
import subprocess
import sys
import textwrap
import time

import pytest

from scripts import procgroup
from scripts.procgroup import raise_on_sigterm, run_with_timeout

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")


def alive(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().split(")")[-1].split()[0] != "Z"
    except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
        return False   # gone, or reaped while /proc/<pid>/stat was read (empty/truncated)


def test_normal_exit_returns_status():
    assert run_with_timeout(["sh", "-c", "exit 3"], 10) == (3, False)


def test_timeout_sends_sigint_to_the_group(tmp_path):
    out = tmp_path / "got"
    t0 = time.time()
    rc, timed_out = run_with_timeout(
        ["bash", "-c", "trap 'echo INT > %s; exit 0' INT; while true; do sleep 0.1; done" % out],
        timeout=1, grace=5)
    assert timed_out and rc == 0
    assert out.read_text().strip() == "INT"
    assert time.time() - t0 < 5


def test_sigint_ignored_escalates_to_sigkill():
    t0 = time.time()
    rc, timed_out = run_with_timeout(["bash", "-c", "trap '' INT; sleep 600"], timeout=1, grace=1)
    assert timed_out and rc == -signal.SIGKILL
    assert time.time() - t0 < 10


def test_grandchildren_die_with_the_group(tmp_path):
    """QEMU is a grandchild (run.<arch>.sh -> qemu); it must not survive."""
    pidfile = tmp_path / "gc"
    run_with_timeout(["bash", "-c", "trap '' INT; sleep 600 & echo $! > %s; wait" % pidfile],
                     timeout=1, grace=1)
    gc = int(pidfile.read_text())
    for _ in range(50):
        if not alive(gc):
            break
        time.sleep(0.1)
    assert not alive(gc)


def test_interruption_stops_the_group(tmp_path):
    """Ctrl-C (KeyboardInterrupt) or SIGTERM (SystemExit via raise_on_sigterm)
    while waiting: the group is stopped before the exception propagates."""
    pidfile = tmp_path / "child"

    def interrupt(signum, frame):
        raise KeyboardInterrupt
    old = signal.signal(signal.SIGALRM, interrupt)
    signal.alarm(1)
    try:
        with pytest.raises(KeyboardInterrupt):
            run_with_timeout(["bash", "-c", "echo $$ > %s; exec sleep 600" % pidfile],
                             timeout=60, grace=2)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)
    assert not alive(int(pidfile.read_text()))


# ------------------------------------------------- signals to us

@pytest.fixture
def handlers():
    """raise_on_sigterm() changes them for the whole process."""
    sigs = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    old = [signal.getsignal(s) for s in sigs]
    yield
    for sig, handler in zip(sigs, old):
        signal.signal(sig, handler)


STUBBORN = textwrap.dedent("""\
    import os, sys
    sys.path.insert(0, sys.argv[1])
    from scripts.procgroup import raise_on_sigterm, run_with_timeout
    raise_on_sigterm()
    try:
        run_with_timeout(["bash", "-c", "trap '' INT TERM HUP; echo $$; while :; do /bin/sleep 0.05; done"],
                         60, grace=1)
    finally:
        print("returned", flush=True)
""")


@pytest.mark.parametrize("sigs, code", [((signal.SIGTERM, signal.SIGTERM), 143), ((signal.SIGINT, signal.SIGINT), -2),
                                        ((signal.SIGHUP, signal.SIGINT, signal.SIGTERM), 129)])
def test_further_signals_do_not_cut_off_the_stop(repo_root, sigs, code):
    """The second one left stop_group() before the SIGKILL: the command, which
    ignores the first signals, lived on."""
    p = subprocess.Popen([sys.executable, "-c", STUBBORN, str(repo_root)], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True)
    pid = int(p.stdout.readline())
    try:
        for sig in sigs:
            p.send_signal(sig)
            time.sleep(0.4)          # Popen.wait() goes on for 0.25 s after a Ctrl-C
        assert p.stdout.readline() == "returned\n"
        assert not alive(pid)
        assert p.wait(timeout=10) == code                   # of the first one
    finally:
        p.kill()
        p.wait()
        p.stdout.close()
        if alive(pid):
            os.killpg(pid, signal.SIGKILL)


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_while_the_command_is_being_started(handlers, monkeypatch, sig):
    """It hit before run_with_timeout() knew the process: nobody stopped it."""
    started = []
    real = subprocess.Popen

    def popen(*args, **kw):
        started.append(real(*args, **kw))
        os.kill(os.getpid(), sig)
        return started[0]
    raise_on_sigterm()
    monkeypatch.setattr(procgroup.subprocess, "Popen", popen)
    try:
        with pytest.raises((SystemExit, KeyboardInterrupt)):
            run_with_timeout(["sleep", "600"], 60, grace=2)
        assert not alive(started[0].pid)
    finally:
        started[0].kill()
        started[0].wait()
    assert signal.pthread_sigmask(signal.SIG_BLOCK, ()) == set()


UNKILLABLE = textwrap.dedent("""\
    import signal, subprocess, sys, time
    sys.path.insert(0, sys.argv[1])
    from scripts import procgroup
    procgroup.KILL_WAIT = 0.5
    procgroup.raise_on_sigterm()
    real, killed = procgroup._signal_group, []

    class Stuck(subprocess.Popen):          # as in an uninterruptible system call: it does not end
        def wait(self, timeout=None):
            if not killed:
                return super().wait(timeout)
            time.sleep(1000 if timeout is None else timeout)
            raise subprocess.TimeoutExpired(self.args, timeout)
    procgroup.subprocess.Popen = Stuck

    def signal_group(pgid, sig):
        killed.append(sig)
        return real(pgid, sig)
    procgroup._signal_group = signal_group
    print("started", flush=True)
    try:
        print(procgroup.run_with_timeout(["sleep", "300"], float(sys.argv[2]), grace=0.2), flush=True)
    finally:
        print("locks released", flush=True)
""")


@pytest.mark.parametrize("timeout, said, code", [("60", "locks released\n", 143), ("0.2", "(None, True)\nlocks released\n", 0)])
def test_a_command_that_does_not_end_after_sigkill(repo_root, timeout, said, code):
    """Our signals are blocked meanwhile: without a limit only SIGKILL ended the program."""
    p = subprocess.Popen([sys.executable, "-c", UNKILLABLE, str(repo_root), timeout], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline() == "started\n"
        if code:
            time.sleep(0.3)
            p.send_signal(signal.SIGTERM)
        out, err = p.communicate(timeout=15)
    finally:
        p.kill()
        p.wait()
    assert out == said and p.returncode == code
    assert "has not ended 0 s after SIGKILL; going on without it" in err


def test_a_signal_that_left_the_lock_of_popen_taken(repo_root):
    """Popen.wait(timeout) takes a lock before its `try`. The stop waited for that lock
    for ever, with our signals blocked."""
    program = """if 1:
        import signal, subprocess, sys, time
        sys.path.insert(0, sys.argv[1])
        from scripts import procgroup
        proc = subprocess.Popen(["sleep", "300"], start_new_session=True)
        proc._waitpid_lock.acquire()
        start = time.monotonic()
        procgroup.stop_group(proc, signal.SIGTERM, grace=1)
        print(proc.returncode, time.monotonic() - start < 0.9)
    """
    p = subprocess.run([sys.executable, "-c", program, str(repo_root)], stdout=subprocess.PIPE, text=True, timeout=10)
    assert p.stdout == "-15 True\n"


def test_the_command_does_not_inherit_blocked_signals(tmp_path):
    out = tmp_path / "status"
    with open(out, "w") as f:
        assert run_with_timeout(["grep", "SigBlk", "/proc/self/status"], 10, stdout=f) == (0, False)
    assert int(out.read_text().split()[1], 16) == 0


def test_a_command_that_cannot_be_started(handlers):
    with pytest.raises(FileNotFoundError):
        run_with_timeout(["/no/such/command"], 10)
    assert signal.pthread_sigmask(signal.SIG_BLOCK, ()) == set()


@pytest.mark.parametrize("sig", [signal.SIGHUP, signal.SIGINT, signal.SIGTERM])
def test_an_ignored_signal_stays_ignored(handlers, sig):
    """nohup starts its command with SIGHUP ignored, a shell script its background
    jobs with SIGINT ignored."""
    signal.signal(sig, signal.SIG_IGN)
    raise_on_sigterm()
    assert signal.getsignal(sig) == signal.SIG_IGN


def test_only_the_first_signal_raises(handlers, capfd):
    raise_on_sigterm("stopping\n")
    me = os.getpid()
    with pytest.raises(ValueError):                      # the cleanup's own error, not a second SystemExit
        try:
            os.kill(me, signal.SIGTERM)
        except SystemExit as e:
            assert e.code == 143
            os.kill(me, signal.SIGINT)
            try:
                raise ValueError
            finally:
                os.kill(me, signal.SIGHUP)
    assert capfd.readouterr().err == "stopping\n"
    with pytest.raises(KeyboardInterrupt):               # that one is over: heard again
        os.kill(me, signal.SIGINT)
