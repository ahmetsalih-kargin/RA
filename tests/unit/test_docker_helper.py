"""docker-helper.py builds docker command lines without a shell
(REFACTORING_PLAN 2.6, SECURITY.md S6). Docker itself is never called."""

import csv
import importlib.util
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import time
from collections import Counter

import pytest

import firmae

pytest.importorskip("coloredlogs")
pytest.importorskip("psycopg2")

EVIL = "fw$(touch PWNED);`id`.bin"


@pytest.fixture
def dh(repo_root, tmp_path, monkeypatch):
    for name in [n for n in os.environ if n.startswith("FIRMAE_")]:
        monkeypatch.delenv(name)
    spec = importlib.util.spec_from_file_location("docker_helper", repo_root / "docker-helper.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    calls = []

    def fake(argv, *args, **kwargs):
        assert not kwargs.get("shell"), "shell=True used"
        assert isinstance(argv, list), "command passed as a string"
        calls.append(argv)
        if argv[:3] == ["docker", "exec", "-d"]:
            for end, content in ((".log", helper.container_log), (".status", helper.container_status)):
                if content is not None:
                    (tmp_path / "scratch" / (argv[-1] + end)).write_bytes(content)
        return b""

    monkeypatch.setattr(mod.sp, "check_output", fake)
    monkeypatch.setattr(mod.sp, "call", lambda *a, **kw: (fake(*a, **kw), 0)[1])

    real_run = subprocess.run      # mod.sp IS subprocess: other callers keep the real one

    def fake_run(argv, *args, **kwargs):      # docker exec ... pgrep: still running
        if isinstance(argv, list) and argv[:1] == ["docker"]:
            assert not kwargs.get("shell")
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0)
        return real_run(argv, *args, **kwargs)
    monkeypatch.setattr(mod.sp, "run", fake_run)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    monkeypatch.setattr(mod.util, "get_iid", lambda path, ip: "")
    (tmp_path / "scratch").mkdir()
    helper = mod.docker_helper(str(tmp_path))
    helper.container_log = b"[*] start\n\n"        # what the container writes when it starts
    helper.container_status = None                 # and when run.sh has ended: b"<exit status>\n"
    monkeypatch.setattr(mod, "available_loop", lambda: "5")
    calls.clear()
    handlers = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    yield helper, calls, tmp_path
    for s, handler in handlers.items():       # main() replaces them
        signal.signal(s, handler)


def test_check_mode_passes_names_as_arguments(dh):
    helper, calls, root = dh
    helper._run_core("-c", "d;link", "/fw dir/" + EVIL, "docker0_x")
    run, exe = calls[0], calls[1]
    assert run[:4] == ["docker", "run", "-dit", "--rm"]
    assert "/fw dir:/work/firmwares:ro" in run
    assert exe[:4] == ["docker", "exec", "-d", "docker0_x"]
    assert exe[4:6] == ["bash", "-c"]
    script = exe[6]
    assert EVIL not in script and "d;link" not in script     # never pasted into the script
    assert exe[7:] == ["_", "-c", "d;link", EVIL, "docker0_x"]     # positional parameters $1..$4
    assert '> "/work/FirmAE/scratch/$4.log" 2>&1' in script


def test_positional_parameters_are_not_evaluated_by_bash(dh, tmp_path):
    """Run the in-container script with a fake run.sh to prove $3 stays inert."""
    helper, _, _ = dh
    work = tmp_path / "work"
    work.mkdir()
    (work / "run.sh").write_text('#!/bin/sh\nprintf "%s|" "$@"\n')
    (work / "run.sh").chmod(0o755)
    script = helper.RUN_IN_CONTAINER.replace("/work/FirmAE", str(work))
    out = subprocess.run(["bash", "-c", script, "_", "-c", "d;link", EVIL],
                         cwd=tmp_path, capture_output=True, text=True)
    assert out.stdout == "-c|d;link|/work/firmwares/%s|" % EVIL
    assert not (tmp_path / "PWNED").exists() and not (work / "PWNED").exists()


def set_tty(monkeypatch, helper, tty):
    stdin = type("Stdin", (), {"isatty": lambda self: tty})()
    monkeypatch.setattr(_mod(helper)["sys"], "stdin", stdin)


def test_debug_mode_is_interactive(dh, monkeypatch):
    helper, calls, _ = dh
    set_tty(monkeypatch, helper, True)
    helper._run_core("-d", "auto", "/fw/" + EVIL, "docker0_x")
    assert calls[1][:4] == ["docker", "exec", "-it", "docker0_x"]
    assert calls[1][-3:] == ["-d", "auto", EVIL]


@pytest.mark.parametrize("mode", ["-d", "-r"])
def test_without_a_terminal_the_pipeline_runs_in_the_foreground(dh, monkeypatch, mode):
    """GUI job (stdin is /dev/null): `docker exec -t` refuses to start, and the
    shell of run mode would end at once and take the container with it."""
    helper, calls, _ = dh
    set_tty(monkeypatch, helper, False)
    assert helper._run_core(mode, "auto", "/fw/" + EVIL, "docker0_x") == ("docker0_x", 0)
    assert calls[1:] == [["docker", "exec", "-i", "docker0_x", "bash", "-c", helper.RUN_IN_CONTAINER,
                          "_", mode, "auto", EVIL]]


def test_run_mode_on_a_terminal_starts_the_pipeline_and_opens_a_shell(dh, monkeypatch):
    helper, calls, _ = dh
    set_tty(monkeypatch, helper, True)
    assert helper._run_core("-r", "auto", "/fw/x.bin", "docker0_x") == ("docker0_x", 0)
    assert calls[1][:4] == ["docker", "exec", "-d", "docker0_x"]
    assert calls[2:] == [["docker", "exec", "-it", "docker0_x", "bash", "-c", "bash; exit 0"]]


def test_run_mode_reports_a_pipeline_that_ended_before_the_shell(dh, monkeypatch, caplog):
    """An unreachable database used to show only in the log, with exit status 0."""
    helper, _, _ = dh
    set_tty(monkeypatch, helper, True)
    helper.container_log, helper.container_status = b"[*] start\n[-] docker container failed to connect\n", b"12\n"
    assert helper._run_core("-r", "auto", "/fw/x.bin", "docker0_x") == ("docker0_x", 12)
    assert caplog.messages[-1] == ("[-] docker0_x: exit 12 (DATABASE): docker container failed to connect "
                                   "(log: scratch/docker0_x.log)")


@pytest.mark.parametrize("mode", ["-r", "-c"])
def test_logs_of_other_runs_are_left_alone(dh, monkeypatch, mode):
    """scratch/ may belong to root and the caller only to the docker group."""
    helper, _, root = dh
    set_tty(monkeypatch, helper, True)
    others = [root / "scratch" / n for n in ("x.bin.log", "docker0_x.bin_0.log")]
    for log in others:
        log.write_text("another run")
    helper._run_core(mode, "auto", "/fw/x.bin", "docker0_x")
    assert [log.read_text() for log in others] == ["another run"] * 2


@pytest.mark.parametrize("rc, code", [(1, 1), (50, 50), (126, 1), (137, 1)])
@pytest.mark.parametrize("tty", [True, False])
@pytest.mark.parametrize("flag", ["-ed", "-er"])
def test_failed_debug_or_run_command_makes_the_process_fail(dh, monkeypatch, tmp_path, flag, tty, rc, code):
    helper, calls, root = dh
    mod = _mod(helper)
    set_tty(monkeypatch, helper, tty)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    monkeypatch.setattr(mod["sp"], "call", lambda argv: rc)
    monkeypatch.setattr(mod["docker_helper"], "stop_core", lambda self, n: b"")
    monkeypatch.setitem(mod, "available_loop", lambda: "5")
    monkeypatch.chdir(root)
    monkeypatch.setattr(mod["sys"], "argv", ["docker-helper.py", flag, str(fw)])
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    # run mode on a terminal: the status is the shell's, the pipeline still runs
    assert e.value.code == (1 if flag == "-er" and tty else code)
    monkeypatch.setattr(mod["sp"], "call", lambda argv: 0)
    mod["main"]()                                  # success: returns normally


@pytest.mark.parametrize("mode, tty, code", [("-d", True, 0), ("-d", False, 0), ("-r", False, 130), ("-r", True, 1)])
def test_ctrl_c_is_the_normal_end_of_the_debug_console(dh, monkeypatch, caplog, mode, tty, code):
    """run.sh -d ends with 130 (ExitCode.SIGINT) then."""
    helper, _, _ = dh
    set_tty(monkeypatch, helper, tty)
    monkeypatch.setattr(_mod(helper)["sp"], "call", lambda argv: 130)
    assert helper._run_core(mode, "auto", "/fw/x.bin", "docker0_x") == ("docker0_x", code)
    assert bool([r for r in caplog.records if r.levelname == "ERROR"]) is bool(code)


# The docker client: it accepts these signals even if it was started with them
# blocked. "run" and "stop" take a moment; what they did is logged at the end.
FAKE_DOCKER = r"""#!%s
import os, signal, sys, time
signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM, signal.SIGHUP, signal.SIGINT})
signal.signal(signal.SIGINT, signal.SIG_DFL)      # no traceback of this script
argv = " ".join(sys.argv[1:])
def log(text):
    with open(os.environ["DOCKER_LOG"], "a") as f:
        f.write(text + "\n")
if argv.startswith("run --rm"):
    print(5)
elif argv.startswith("run -dit"):
    log("run begin"); time.sleep(0.5); log("run end")
elif argv.startswith("stop"):
    log("stop begin"); time.sleep(0.5); log("stop end")
elif "kill -TERM --" in argv:
    log("stop pipeline")
elif " pgrep " in argv:
    sys.exit(1)
elif "release_container_loops" in argv:
    log("release loops")
elif "./run.sh" in argv:
    if argv.startswith("exec -d "):               # this client ends before run.sh starts
        if os.fork():
            sys.exit()
        os.close(1)
        time.sleep(0.1)
    log("run.sh")
    if argv.startswith("exec -i "):
        time.sleep(60)
"""

DRIVER = """
import runpy, signal, sys, time
signal.signal(signal.SIGINT, signal.default_int_handler)
real = time.sleep
time.sleep = lambda s: real(min(s, 0.05))
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""

# The first SIGTERM of each process has no effect, as when Python ignores the exception
# of the handler because it comes up in a __del__
LOSE_SIGTERM = """
import signal, scripts.procgroup as procgroup
def raise_on_sigterm(real=procgroup.raise_on_sigterm):
    real()
    handler, lost = signal.getsignal(signal.SIGTERM), []
    signal.signal(signal.SIGTERM, lambda *args: handler(*args) if lost else lost.append(1))
procgroup.raise_on_sigterm = raise_on_sigterm
"""


def start_cli(repo_root, tmp_path, args, docker=FAKE_DOCKER % sys.executable, driver=DRIVER, **settings):
    """docker-helper.py in a process group of its own, with that docker; also returns docker's log."""
    (tmp_path / "bin").mkdir()
    client = tmp_path / "bin" / "docker"
    client.write_text(docker)
    client.chmod(0o755)
    root = tmp_path / "root"
    root.mkdir()
    log = tmp_path / "log"
    log.write_text("")
    env = {k: v for k, v in os.environ.items() if not k.startswith("FIRMAE_")}
    env.update(PATH="%s:%s" % (tmp_path / "bin", env["PATH"]), PYTHONPATH=str(repo_root), DOCKER_LOG=str(log),
               FIRMAE_DB_PORT="1", **settings)           # nothing listens there
    return subprocess.Popen([sys.executable, "-c", driver, str(repo_root / "docker-helper.py"), *args],
                            cwd=str(root), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, start_new_session=True), log


def signal_group(p, log, sig, *moments):
    """Send sig to the process group of p at each moment: when these lines are all in
    docker's log. Returns the output of p, once it has ended."""
    try:
        for lines in moments:
            deadline = time.monotonic() + 30
            while Counter(lines) - Counter(log.read_text().splitlines()):
                assert p.poll() is None and time.monotonic() < deadline, log.read_text()
                time.sleep(0.02)
            os.killpg(p.pid, sig)
        return p.communicate(timeout=30)[0].decode()
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        p.stdout.close()


def check_end(p, sig, out):
    """Exit status 128 + sig for a shell; after Ctrl-C also one line that says so."""
    assert p.returncode == (-sig if sig == signal.SIGINT else 128 + sig), out
    assert "Traceback" not in out
    assert out.count("[-] interrupted\n") == (sig == signal.SIGINT), out


@pytest.mark.linux
@pytest.mark.parametrize("flag, when, sig", [
    ("-er", "run.sh", signal.SIGTERM), ("-ed", "run.sh", signal.SIGTERM), ("-ec", "run.sh", signal.SIGTERM),
    ("-ea", "run.sh", signal.SIGTERM), ("-er", "run begin", signal.SIGTERM), ("-er", "run.sh", signal.SIGHUP),
    ("-er", "run begin", signal.SIGINT), ("-ec", "run begin", signal.SIGINT), ("-er", "run.sh", signal.SIGINT),
    ("-ed", "run.sh", signal.SIGINT), ("-ec", "run.sh", signal.SIGINT), ("-ea", "run.sh", signal.SIGINT)])
def test_sigterm_to_the_group_removes_the_container(repo_root, tmp_path, flag, when, sig):
    """The GUI's Stop: SIGTERM to the process group, maybe a second one while
    the container is being removed. Without a cleanup it stays, with its QEMU.
    Ctrl-C in a terminal: the same."""
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    p, log = start_cli(repo_root, tmp_path, [flag] + (["dlink"] if flag in ("-ec", "-ea") else []) + [str(fw)])
    out = signal_group(p, log, sig, [when], ["stop begin"])
    done = log.read_text().splitlines()
    assert done[:2] == ["run begin", "run end"], done
    assert done[-4:] == ["stop pipeline", "release loops", "stop begin", "stop end"], done
    check_end(p, sig, out)


# The caller ignores SIGTERM: `trap '' TERM`
IGNORE_SIGTERM = """
import signal
signal.signal(signal.SIGTERM, signal.SIG_IGN)
"""

# A waiting worker took the lock of the queue of tasks along: SIGTERM came just after it got it
LOST_LOCK = """
import multiprocessing as mp, threading
def Pool(*args, real=mp.Pool):
    pool = real(*args)
    pool._inqueue._rlock = threading.Lock()       # as main() sees it
    pool._inqueue._rlock.acquire()
    return pool
mp.Pool = Pool
"""


@pytest.mark.linux
@pytest.mark.parametrize("sig, driver", [
    (signal.SIGINT, DRIVER), (signal.SIGTERM, DRIVER), (signal.SIGHUP, DRIVER),
    (signal.SIGINT, LOSE_SIGTERM + DRIVER), (signal.SIGINT, IGNORE_SIGTERM + DRIVER),
    (signal.SIGTERM, IGNORE_SIGTERM + DRIVER), (signal.SIGINT, LOST_LOCK + DRIVER)],
    ids=["INT", "TERM", "HUP", "INT-lost-TERM", "INT-ignored-TERM", "TERM-ignored-TERM", "INT-lost-lock"])
def test_signal_to_a_directory_run_removes_its_containers(repo_root, tmp_path, sig, driver):
    """One container runs, one is being created, one firmware waits for a worker."""
    (tmp_path / "fw").mkdir()
    for name in ("x.bin", "y.bin", "z.bin"):
        (tmp_path / "fw" / name).write_text("x")
    p, log = start_cli(repo_root, tmp_path, ["-ec", "dlink", str(tmp_path / "fw")], driver=driver,
                       FIRMAE_MAX_PARALLEL="2")
    out = signal_group(p, log, sig, ["run.sh", "run begin", "run begin"], ["stop begin"])
    done = Counter(log.read_text().splitlines())
    assert [done[line] for line in ("run begin", "run end", "release loops", "stop end")] == [2] * 4, done
    check_end(p, sig, out)


# The group's SIGTERM comes while main() forks a worker
SIGTERM_IN_FORK = """
import os, signal
once = [1]
os.register_at_fork(after_in_parent=lambda: once and once.pop() and os.killpg(0, signal.SIGTERM))
"""


@pytest.mark.linux
def test_sigterm_while_the_workers_start(repo_root, tmp_path):
    (tmp_path / "fw").mkdir()
    for name in ("x.bin", "y.bin", "z.bin"):
        (tmp_path / "fw" / name).write_text("x")
    p, log = start_cli(repo_root, tmp_path, ["-ec", "dlink", str(tmp_path / "fw")], driver=SIGTERM_IN_FORK + DRIVER)
    out = signal_group(p, log, None)      # it sends the signal itself
    assert "run begin" not in log.read_text()
    check_end(p, signal.SIGTERM, out)


# Ctrl-C comes so late that its handler runs in the call that blocks SIGINT, the Nth of them
SIGINT_IN_SIGMASK = """
import signal
def pthread_sigmask(how, mask, real=signal.pthread_sigmask, calls=[]):
    old = real(how, mask)
    if how == signal.SIG_BLOCK and signal.SIGINT in set(mask):
        calls.append(1)
        if len(calls) == %d:
            raise KeyboardInterrupt
    return old
signal.pthread_sigmask = pthread_sigmask
"""


@pytest.mark.linux
@pytest.mark.parametrize("path, nth, created", [("fw/x.bin", 1, 0), ("fw/x.bin", 2, 1), ("fw", 1, 0)],
                         ids=["creation", "cleanup", "pool"])
def test_ctrl_c_in_the_call_that_blocks_it(repo_root, tmp_path, path, nth, created):
    """SIGINT must not stay blocked: we end by it."""
    (tmp_path / "fw").mkdir()
    (tmp_path / "fw" / "x.bin").write_text("x")
    p, log = start_cli(repo_root, tmp_path, ["-ec", "dlink", str(tmp_path / path)],
                       driver=SIGINT_IN_SIGMASK % nth + DRIVER)
    out = signal_group(p, log, None)
    done = log.read_text().splitlines()
    assert [done.count("run end"), done.count("stop end")] == [created] * 2
    check_end(p, signal.SIGINT, out)


@pytest.mark.linux
@pytest.mark.parametrize("commands", [["ps"], ["ps", "info"], ["ps", "info", "ps"]])
def test_ctrl_c_before_the_container_is_created(repo_root, tmp_path, commands):
    """While docker_helper() asks docker, or (the second ps) prune_logs() does."""
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    p, log = start_cli(repo_root, tmp_path, ["-ec", "dlink", str(fw)], FIRMAE_LOCK_PRUNE_DAYS="7", docker="""#!/bin/sh
echo "$1" >> "$DOCKER_LOG"
[ "$(wc -l < "$DOCKER_LOG")" -lt %d ] || exec sleep 60
""" % len(commands))
    out = signal_group(p, log, signal.SIGINT, commands)
    assert log.read_text().splitlines() == commands
    check_end(p, signal.SIGINT, out)


@pytest.mark.linux
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
@pytest.mark.parametrize("when", ["stop pipeline", "stop begin"])
def test_signal_during_the_cleanup_of_a_run_that_ended_by_itself(repo_root, tmp_path, when, sig):
    """The first signal then: nothing is on its way yet that makes the handler ignore it."""
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    p, log = start_cli(repo_root, tmp_path, ["-ec", "dlink", str(fw)])
    out = signal_group(p, log, sig, [when])
    assert log.read_text().splitlines()[-4:] == ["stop pipeline", "release loops", "stop begin", "stop end"], out
    check_end(p, sig, out)


def test_ctrl_c_is_held_back_for_the_creation_and_the_cleanup(dh, monkeypatch, tmp_path):
    helper, _, _ = dh
    mod = _mod(helper)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    set_tty(monkeypatch, helper, False)
    blocked = {}

    def record(name):
        blocked[name] = signal.pthread_sigmask(signal.SIG_BLOCK, []) & {signal.SIGTERM, signal.SIGINT}
    monkeypatch.setattr(mod["sp"], "check_output", lambda argv, **kw: record("create"))
    monkeypatch.setattr(mod["sp"], "call", lambda argv: record("run") or 0)
    monkeypatch.setattr(helper, "stop_core", lambda name: record("cleanup"))
    assert mod["runner"]((0, helper, "-r", "auto", str(fw))) == 0
    record("after")
    both = {signal.SIGTERM, signal.SIGINT}
    assert blocked == {"create": both, "run": set(), "cleanup": both, "after": set()}


@pytest.mark.parametrize("sig, end", [(signal.SIGTERM, SystemExit), (signal.SIGINT, KeyboardInterrupt)])
@pytest.mark.parametrize("error", [None, subprocess.CalledProcessError(-2, ["docker", "exec"])])
def test_signal_just_before_the_cleanup_does_not_skip_it(dh, monkeypatch, tmp_path, error, sig, end):
    """Ctrl-C ends the docker client of a pool worker, and main() then the worker."""
    helper, _, _ = dh
    mod = _mod(helper)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    stopped = []

    def run_core(mode, brand, firmware_path, docker_name):
        helper.started.add(docker_name)
        if error:
            raise error
        return docker_name, 0

    def defer_sigterm(*also, real=mod["defer_sigterm"]):
        os.kill(os.getpid(), sig)
        return real(*also)
    monkeypatch.setattr(helper, "_run_core", run_core)
    monkeypatch.setattr(helper, "stop_core", stopped.append)
    monkeypatch.setitem(mod, "defer_sigterm", defer_sigterm)
    signal.signal(signal.SIGINT, signal.default_int_handler)
    with pytest.raises(end) as e:
        mod["run_single"]((0, helper, "-c", "b", str(fw)))
    assert getattr(e.value, "code", 143) == 143 and len(stopped) == 1
    assert not signal.pthread_sigmask(signal.SIG_BLOCK, []) & {signal.SIGTERM, signal.SIGINT}


def test_run_single_keeps_nohup(dh, monkeypatch):
    mod = _mod(dh[0])
    seen = []
    monkeypatch.setitem(mod, "runner", lambda args: seen.append(
        [signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)]) or True)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    assert mod["run_single"](()) is True
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    mod["run_single"](())
    assert callable(seen[0][0]) and seen[0][1] == signal.SIG_IGN
    assert callable(seen[1][1]) and seen[1][1] != signal.SIG_IGN


def test_run_command_and_script(dh):
    helper, calls, _ = dh
    helper.run_command("core1", "ls; id")
    helper.run_script("core1", "some/dir/x.sh")
    assert calls == [["docker", "exec", "core1", "bash", "-c", "ls; id"],
                     ["docker", "cp", "some/dir/x.sh", "core1:/"],
                     ["docker", "exec", "core1", "/x.sh"]]


# ---------------------------------------------------------- hardening fixes

def _mod(helper):
    return type(helper).__init__.__globals__


def test_waits_for_iid_instead_of_giving_up_on_first_empty_answer(dh, monkeypatch):
    helper, calls, root = dh
    mod = _mod(helper)
    answers = iter([""] * 20 + [5])
    n = []
    monkeypatch.setattr(mod["util"], "get_iid", lambda p, ip: (n.append(1), next(answers))[1])
    (root / "images").mkdir()
    (root / "images" / "5.tar.gz").write_text("x")
    seen = {}

    def fake_check(name, iid, is_emulation=True, since=None):
        seen["since"] = since
        return True
    monkeypatch.setattr(helper, "check_result", fake_check)
    helper._run_core("-c", "b", "/fw/x.bin", "docker0_x")
    assert len(n) == 21 and isinstance(seen["since"], float)


def test_iid_never_appearing_is_a_failure_and_db_errors_are_retried(dh, monkeypatch):
    helper, calls, root = dh
    mod = _mod(helper)

    def boom(p, ip):
        raise RuntimeError("db down")
    monkeypatch.setattr(mod["util"], "get_iid", boom)
    helper.IID_WAIT_SECONDS = 5
    assert helper._run_core("-c", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", 1)


def test_check_result_ignores_stale_result_file(dh):
    helper, _, root = dh
    d = root / "scratch" / "7"
    d.mkdir()
    res = d / "result"
    res.write_text("true")
    os.utime(res, (1000, 1000))
    assert helper.check_result("d", 7, True, since=time.time()) is None
    os.utime(res, None)
    assert helper.check_result("d", 7, True, since=time.time() - 5) is True
    res.write_text("false")
    assert helper.check_result("d", 7, True, since=time.time() - 5) is False
    res.write_text("partial")                      # only an analysis can be partial
    assert helper.check_result("d", 7, True, since=time.time() - 5) is False


def test_check_result_waits_for_the_content_of_an_empty_file(dh, monkeypatch):
    """`echo true > result` creates the file first."""
    helper, _, root = dh
    (root / "scratch" / "7").mkdir()
    res = root / "scratch" / "7" / "result"
    res.write_text("")
    slept = []
    monkeypatch.setattr(_mod(helper)["time"], "sleep",
                        lambda s: slept.append(s) or len(slept) == 4 and res.write_text("true\n"))
    assert helper.check_result("d", 7, True, since=time.time() - 5) is True
    assert len(slept) == 4


@pytest.mark.parametrize("result, steps, level, text", [
    ("true", "nmap 0\nrsf 0\n", "INFO", "analysis finished"),
    ("partial", "initializer 1\nnmap 0\nrsf 127\n", "WARNING",
     "analysis incomplete, failed steps: initializer (1), rsf (127)"),
    ("partial", None, "WARNING", "analysis incomplete, failed steps: unknown"),
    ("false", "nmap 1\nrsf 1\n", "ERROR", "analysis failed"),
])
def test_partial_analysis_is_not_reported_as_finished(dh, monkeypatch, caplog, result, steps, level, text):
    helper, _, root = dh
    monkeypatch.setattr(_mod(helper)["util"], "get_iid", lambda p, ip: 5)
    (root / "images").mkdir()
    (root / "images" / "5.tar.gz").write_text("x")
    log = root / "scratch" / "5" / "analysis_log"
    log.mkdir(parents=True)
    for path, content in ((log.parent / "result", "true"), (log / "result", result), (log / "steps", steps)):
        if content is not None:
            path.write_text(content + ("" if path.name == "steps" else "\n"))
    future = time.time() + 60                      # written by this run
    os.utime(log.parent / "result", (future, future))
    os.utime(log / "result", (future, future))
    helper.container_status = b"0\n"               # run.sh does not fail for a failed step
    with caplog.at_level("INFO"):
        assert helper._run_core("-a", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", 0)
    outcome = [(r.levelname, r.getMessage()) for r in caplog.records if "analysis" in r.getMessage()]
    assert len(outcome) == 1 and outcome[0][0] == level and text in outcome[0][1]


def test_parse_firmware_list_skips_bad_lines(dh):
    mod = _mod(dh[0])
    out = mod["parse_firmware_list"](["asus,/a/x.bin", "", "garbage", ",/p", "b,", "c,/d,ir/y.bin"])
    assert out == [["asus", "/a/x.bin"], ["c", "/d,ir/y.bin"]]


def test_runner_reports_failure_and_always_stops_container(dh, monkeypatch, tmp_path):
    helper, calls, root = dh
    mod = _mod(helper)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    stopped = []
    monkeypatch.setattr(helper, "stop_core", lambda n: stopped.append(n))

    def explode(iid):
        raise RuntimeError("boom")
    monkeypatch.setattr(helper, "pipeline_running", explode)
    assert mod["runner"]((0, helper, "-c", "b", str(fw))) == 1
    created = [c[c.index("--name") + 1] for c in calls if "--name" in c]
    assert stopped == created and len(stopped) == 1 and stopped[0].startswith("docker0_x.bin_")
    monkeypatch.setattr(helper, "_run_core", lambda *a: ("n", 50))
    assert mod["runner"]((0, helper, "-c", "b", str(fw))) == 50
    assert mod["runner"]((0, helper, "-c", "b", str(tmp_path / "missing"))) == 2
    assert len(stopped) == 1


def test_a_container_this_run_did_not_create_is_never_stopped(dh, monkeypatch, tmp_path, caplog):
    """`docker run` fails, e.g. because the name is taken: by a container of another run."""
    helper, calls, _ = dh
    mod = _mod(helper)
    fw = tmp_path / "x.bin"
    fw.write_text("x")

    def conflict(argv, **kw):
        calls.append(argv)
        raise subprocess.CalledProcessError(125, argv)
    monkeypatch.setattr(mod["sp"], "check_output", conflict)
    code = mod["runner"]((0, helper, "-c", "b", str(fw)))
    assert [c[:2] for c in calls] == [["docker", "run"]]
    assert code == 1
    assert caplog.messages[-1].endswith(": `docker run` exited with status 125 (its message is above)")


def test_batch_exits_nonzero_when_a_firmware_fails(dh, monkeypatch, tmp_path):
    helper, calls, root = dh
    mod = _mod(helper)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    lst = tmp_path / "fw.list"
    lst.write_text("b,%s\nbad line\n\nb,%s\n" % (fw, tmp_path / "nothere"))

    class Res:
        def __init__(self, v):
            self.v = v

        def get(self):
            return self.v

    class Pool:
        def __init__(self, n, initializer):
            pass

        def apply_async(self, fn, args):
            return Res(fn(*args))

        def close(self):
            pass

        def join(self):
            pass
    monkeypatch.setattr(mod["mp"], "Pool", Pool)
    codes = {"x.bin": 0, "y.bin": 50, "z.bin": 30}
    paths = []
    monkeypatch.setattr(mod["docker_helper"], "_run_core", lambda *a: (
        "n", (paths.append(a[3]), codes[os.path.basename(a[3])])[1]))
    monkeypatch.setattr(mod["docker_helper"], "stop_core", lambda self, n: b"")
    monkeypatch.chdir(root)
    monkeypatch.setattr(mod["sys"], "argv", ["docker-helper.py", "-ec", "b", str(lst)])
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    assert e.value.code == 2                       # the missing firmware failed
    lst.write_text("b,%s\n" % fw)
    mod["main"]()                                  # all good: returns normally
    # the first failure in the order of the list counts, as in ./run.sh <directory>;
    # docker needs absolute paths
    (tmp_path / "sub").mkdir()
    for name in ("y.bin", "z.bin"):
        (tmp_path / "sub" / name).write_text("x")
    lst.write_text("b,x.bin\nb,sub/z.bin\nb,sub/y.bin\n")
    paths.clear()
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    assert e.value.code == 30
    assert paths == [str(tmp_path / n) for n in ("x.bin", "sub/z.bin", "sub/y.bin")]
    monkeypatch.setattr(mod["sys"], "argv", ["docker-helper.py", "-ec", "b", "sub"])
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    assert e.value.code == 50 and paths[3:] == [str(tmp_path / "sub" / n) for n in ("y.bin", "z.bin")]


# ---------------------------------------------------------- database port (FIRMAE_DB_PORT)

@pytest.mark.parametrize("env, expected", [
    ({}, []),
    ({"FIRMAE_DB_PORT": "5434"}, ["-e", "FIRMAE_DB_PORT"]),
    ({"FIRMAE_EXTRACT_TMP_MIB": "256"}, ["-e", "FIRMAE_EXTRACT_TMP_MIB"]),
    ({"FIRMAE_DB_PASSWORD": "pw", "FIRMAE_DB_PORT": "5434"},
     ["-e", "FIRMAE_DB_PASSWORD", "-e", "FIRMAE_DB_PORT"]),
    ({"FIRMAE_DOCKER_DB_HOST": "host.docker.internal", "FIRMAE_DB_PORT": "5433"},
     ["-e", "FIRMAE_DB_PORT", "-e", "FIRMAE_DOCKER_DB_HOST"]),
    ({"FIRMAE_EXTRACT_MEM_MIB": "3000"}, ["-e", "FIRMAE_EXTRACT_MEM_MIB"]),
    ({"FIRMAE_HWPROFILE": "off", "FIRMAE_LOCK_PRUNE_DAYS": "7", "FIRMAE_TIMEOUT_ANALYSIS_STEP": "61",
      "FIRMAE_TIMEOUT_HWPROFILE": "62", "FIRMAE_TIMEOUT_IMAGE": "63", "FIRMAE_TIMEOUT_NETWORK": "64",
      "FIRMAE_TIMEOUT_TAR2DB": "65"},
     [a for n in ("HWPROFILE", "LOCK_PRUNE_DAYS", "TIMEOUT_TAR2DB", "TIMEOUT_IMAGE", "TIMEOUT_NETWORK",
                  "TIMEOUT_HWPROFILE", "TIMEOUT_ANALYSIS_STEP") for a in ("-e", "FIRMAE_" + n)]),
    # accounts and directories of the host
    ({"FIRMAE_EXTRACT_USER": "me", "FIRMAE_EXTRACT_TMP": "/mnt/big", "FIRMAE_BROWSER_USER": "me"}, []),
])
def test_container_settings_are_passed_by_name(dh, monkeypatch, env, expected):
    helper, calls, _ = dh
    for name in [n for n in os.environ if n.startswith("FIRMAE_")]:
        monkeypatch.delenv(name, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    helper._run_core("-c", "auto", "/fw/x.bin", "docker0_x")
    run = calls[0]
    image = run.index("fcore")
    passed = [a for i, a in enumerate(run[:image]) if a == "-e" or (i and run[i - 1] == "-e")]
    assert passed == expected
    # only the names: the values never appear on the docker command line
    assert all(v not in run for v in env.values())


# What the panel hands to docker-helper.py and a container does not get by name, and why
NOT_PASSED_ON = {
    "FIRMAE_MAX_PARALLEL": "docker-helper.py's own: how many containers at once",
    "FIRMAE_SLOT_TIMEOUT": "only used together with FIRMAE_MAX_PARALLEL (firmae/slots.py)",
    "FIRMAE_HWMOCK": "hwmock_env_args() checks it and passes it on",
    "FIRMAE_HWMOCK_CONF": "hwmock_env_args() passes on its path inside the container",
    "FIRMAE_QEMU_MEM_MAX": "host mode only, refuse_host_only_limits()",
    "FIRMAE_QEMU_CPU_QUOTA": "host mode only, refuse_host_only_limits()",
    "FIRMAE_QEMU_TASKS_MAX": "host mode only, refuse_host_only_limits()",
    "FIRMAE_EXTRACT_USER": "an account of the host",
    "FIRMAE_EXTRACT_TMP": "a directory of the host",
    "FIRMAE_BROWSER_USER": "an account of the host",
    "FIRMAE_BROWSER_TMP": "a directory of the host",
    "FIRMAE_BROWSER_LOCK_WAIT": "a container's browser has no other run to wait for",
    "FIRMAE_CHROME_NO_SANDBOX": "the analysis only refuses it; without it the sandbox is on",
    "FIRMAE_DOCKER_APPARMOR": "an option of `docker run`, apparmor_flags()",
    "FIRMAE_DOCKER_PRIVILEGED": "refused by run_argv()",
    "FIRMAE_DOCKER_MEMORY": "an option of `docker run`, docker_limit_args()",
    "FIRMAE_DOCKER_CPUS": "an option of `docker run`, docker_limit_args()",
    "FIRMAE_DOCKER_PIDS": "an option of `docker run`, docker_limit_args()",
}


def test_settings_of_the_panel_reach_the_container(dh):
    """A new setting has to be in both lists, or here with a reason."""
    from gui import runner
    passed = set(type(dh[0]).PASSED_ENV)
    assert set(runner.PASSED_SETTINGS) - passed == set(NOT_PASSED_ON)
    assert passed <= set(runner.PASSED_SETTINGS)       # else it is lost between the panel and us


@pytest.mark.parametrize("env, emulation, analysis", [
    ({}, 2400, 75600),
    ({"FIRMAE_TIMEOUT_NETWORK": "6000", "FIRMAE_TIMEOUT_IMAGE": " 0100 "}, 8500, 75600),
    ({"FIRMAE_TIMEOUT_NETWORK": "0"}, None, 75600),            # no limit
    ({"FIRMAE_TIMEOUT_ANALYSIS_STEP": "1800"}, 2400, 12600),   # for each of the five steps
    ({"FIRMAE_TIMEOUT_ANALYSIS_STEP": "0"}, 2400, None),
    # not set for firmae/pipeline.py either; a week at most
    ({"FIRMAE_TIMEOUT_TAR2DB": "", "FIRMAE_TIMEOUT_IMAGE": "1h", "FIRMAE_TIMEOUT_NETWORK": "\u0663",
      "FIRMAE_TIMEOUT_HWPROFILE": "9" * 13, "FIRMAE_TIMEOUT_ANALYSIS_STEP": "1h"}, 2400, 75600),
    ({"FIRMAE_TIMEOUT_TAR2DB": "9" * 12}, 2400 + 7 * 86400, 75600),
])
def test_we_do_not_give_up_before_the_limits_of_the_stages(dh, monkeypatch, env, emulation, analysis):
    helper, _, _ = dh
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    waits = []
    monkeypatch.setattr(helper, "wait_for", lambda name, seconds, ready: waits.append(seconds))
    helper.check_result("docker0_x", 5, True)
    helper.check_result("docker0_x", 5, False)
    assert waits == [emulation, analysis]


def test_the_steps_of_the_analysis_and_their_limit_are_those_of_the_script(dh, repo_root):
    mod = _mod(dh[0])
    script = (repo_root / "analyses" / "analyses_all.sh").read_text(encoding="utf-8")
    assert re.findall(r"^STEP_LIMIT=(.*)$", script, re.M) == [str(mod["ANALYSIS_STEP_LIMIT"])]
    assert len(re.findall(r"^record_step \w+ ", script, re.M)) == len(mod["ANALYSIS_LIMITS"])


@pytest.mark.parametrize("status, code, late", [(b"60\n", 60, 1), (None, 1, 16)])
def test_the_long_wait_for_the_analysis_ends_with_the_pipeline(dh, registered, monkeypatch, caplog,
                                                              status, code, late):
    """After two hours the pipeline ends without a result: with an exit status, or
    without one (its container was killed)."""
    helper, _, root = dh
    registered("true")
    clock = [0]
    end = 7200

    def sleep(seconds):
        clock[0] += seconds
        if clock[0] >= end and status:
            (root / "scratch" / "docker0_x.status").write_bytes(status)
    monkeypatch.setattr(_mod(helper)["time"], "sleep", sleep)
    monkeypatch.setattr(helper, "pipeline_running", lambda name: clock[0] < end)
    assert helper._run_core("-a", "b", str(root / "x.bin"), "docker0_x") == ("docker0_x", code)
    assert end <= clock[0] <= end + late + 1       # + 1: one last look for the status
    assert "exit %d (" % code in caplog.messages[-1]


# ---------------------------------------------------------- database address (FIRMAE_DOCKER_DB_HOST)

@pytest.mark.parametrize("value", [
    None, "", "172.17.0.1", "::1", "fd00::5", "::ffff:10.0.0.1", "host.docker.internal", "db",
    "db-1.example.org", "1st.example.org", "a" * 63, ".".join(["a" * 61] * 4)])
def test_db_host_accepts(dh, value):
    _mod(dh[0])["check_db_host"]({} if value is None else {"FIRMAE_DOCKER_DB_HOST": value})


@pytest.mark.parametrize("value", [
    "/var/run/postgresql", "-h", "--privileged", "a,b", "10.0.0.1,10.0.0.2", "a b", " a", "a ", "a\n", "\n",
    "a=b", "host=a", "a'b", 'a"b', "a;b", "$(id)", "a/b", "a:5433", "10.0.0.1:5433", "[::1]", "::1]",
    "fe80::1%eth0", "fe80::1%a b", "1.2.3", "127.1", "999.1.1.1", "2130706433", "0x7f000001", "::g",
    ".a", "a.", "a..b", "-a.b", "a-.b", "a.b-", "a_b", "\u00e9.example", "\u0661.1.1.1", "a" * 64,
    ".".join(["a" * 61] * 4) + "aaaaaaa", "postgres://firmadyne:s3cret@db/firmware"])
def test_db_host_rejects_without_repeating_the_value(dh, value):
    mod = _mod(dh[0])
    with pytest.raises(mod["DockerSetupError"], match="FIRMAE_DOCKER_DB_HOST must be") as e:
        mod["check_db_host"]({"FIRMAE_DOCKER_DB_HOST": value})
    assert "s3cret" not in str(e.value)


def test_db_host_is_for_the_container_only(dh, clean_env):
    """The host side keeps asking 127.0.0.1; a bad value starts no container."""
    helper, calls, _ = dh
    mod = _mod(helper)
    asked = []
    clean_env.setattr(mod["util"], "get_iid", lambda path, ip: asked.append(ip) or "")
    clean_env.setattr(helper, "IID_WAIT_SECONDS", 2)
    clean_env.setenv("FIRMAE_DOCKER_DB_HOST", "host.docker.internal")
    assert helper._run_core("-c", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", 124)
    assert asked == ["127.0.0.1"] * 2 and "FIRMAE_DOCKER_DB_HOST" in calls[0]
    calls.clear()
    clean_env.setenv("FIRMAE_DOCKER_DB_HOST", "a,b")
    with pytest.raises(mod["DockerSetupError"], match="FIRMAE_DOCKER_DB_HOST"):
        helper._run_core("-c", "b", "/fw/x.bin", "docker0_x")
    assert calls == []


NO_DATABASE = (b"[*] /work/firmwares/x\xff.bin emulation start!!!\n",        # file names need not be UTF-8
               b"[-] docker container failed to connect to the hosts' postgresql! Tried 172.17.0.1 port 5433; more\n")


@pytest.mark.parametrize("iid, late", [("", False), (5, False), (5, True)])
def test_unreachable_database_shows_the_containers_message(dh, clean_env, caplog, iid, late):
    """The container knows which address it tried; its line is repeated as is. Also
    for an image that is registered already (iid), and when the message comes only
    after a connection timeout (late): the results of its earlier run stay."""
    helper, _, root = dh
    if late:
        helper.container_log = NO_DATABASE[0]
    else:
        helper.container_log, helper.container_status = b"".join(NO_DATABASE), b"12\n"
    work = root / "scratch" / "5"
    work.mkdir()
    (work / "x.bin.log").write_text("earlier run")
    (root / "images").mkdir()
    (root / "images" / "5.tar.gz").write_text("x")
    clean_env.setattr(_mod(helper)["util"], "get_iid", lambda path, ip: iid)

    def ended(*a, **kw):
        (root / "scratch" / "docker0_x.log").write_bytes(b"".join(NO_DATABASE))
        (root / "scratch" / "docker0_x.status").write_text("12\n")
    clean_env.setattr(helper, "check_result", ended)
    assert helper._run_core("-c", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", 12)
    assert caplog.messages[-1] == ("[-] docker0_x: exit 12 (DATABASE): docker container failed to connect to the "
                                   "hosts' postgresql! Tried 172.17.0.1 port 5433; more (log: scratch/docker0_x.log)")
    assert not [m for m in caplog.messages if "emulation failed" in m]
    assert [p.name for p in work.iterdir()] == ["x.bin.log"] and (work / "x.bin.log").read_text() == "earlier run"


@pytest.mark.parametrize("status, code", [("12\n", 12), (None, 1)])
def test_the_wait_for_the_tarball_ends_with_the_pipeline(dh, clean_env, caplog, status, code):
    """Registered image, images/<iid>.tar.gz gone, and the pipeline ends while we wait
    for it, with an exit status or (container killed) without: that took 5 minutes."""
    helper, _, root = dh
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        if len(slept) == 30 and status:
            (root / "scratch" / "docker0_x.status").write_text(status)
    clean_env.setattr(_mod(helper)["time"], "sleep", sleep)
    clean_env.setattr(_mod(helper)["util"], "get_iid", lambda path, ip: 5)
    clean_env.setattr(helper, "pipeline_running", lambda name: status is not None or len(slept) < 30)
    assert helper._run_core("-c", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", code)
    assert 30 <= len(slept) <= 30 + helper.PIPELINE_CHECK_SECONDS + 3
    assert ("exit %d (" % code) in caplog.messages[-1]


def reason(helper, log, code=50):
    with open(os.path.join(helper.scratch, "docker0_x.log"), "wb") as f:
        f.write(log)
    return helper.last_error(("docker0_x.log",), code)


def test_containers_message_is_harmless_on_a_terminal(dh):
    log = NO_DATABASE[0] + ("[-] container failed \x1b]0;PWNED\x07\x1b[2J\x08\x9b31m\u202e "
                            "ge\u00e7ersiz\n").encode()
    assert reason(dh[0], log) == "container failed ?]0;PWNED??[2J??31m? ge\u00e7ersiz"


def test_containers_message_is_read_up_to_a_limit(dh):
    longest = ("container failed to connect to the hosts' postgresql! Tried %s port 65535: %s (settings: "
               "FIRMAE_DOCKER_DB_HOST, with Docker Desktop host.docker.internal; FIRMAE_DB_PORT; "
               "FIRMAE_DB_PASSWORD)" % ("a" * 253, "x" * 1000))      # util.py cuts the reason there
    assert reason(dh[0], b"[*] start\n[-] docker %s\n" % longest.encode()) == "docker " + longest
    assert len(reason(dh[0], b"[-] " + b"x" * 10000)) == dh[0].LOG_LINE_MAX
    # only the end of a long log is looked at
    assert reason(dh[0], b"[-] first\n" + b"y\n" * dh[0].LOG_TAIL_BYTES) == "y"


@pytest.mark.parametrize("log, code, expected", [
    (b"[-] inferKernel.py exit 1 (continuing)\n[-] Web unreachable\n[hw] gpio=failing\n\n", 50, "Web unreachable"),
    (b"[\x1b[31m-\x1b[0m] Analysis refused (see above)\ncleanup\n", 60, "Analysis refused (see above)"),
    (b"[-] continuing\nTraceback (most recent call last):\n  x\nValueError: bad\n", 1, "ValueError: bad"),
    (b"bash: ./run.sh: No such file or directory\n", 1, "bash: ./run.sh: No such file or directory"),
    (b"", 1, ""),
])
def test_the_reason_is_the_last_error_line_of_the_log(dh, log, code, expected):
    assert reason(dh[0], log, code) == expected


# ---------------------------------------------------------- libhwmock (FIRMAE_HWMOCK, opt-in)

def hwmock_run(dh, monkeypatch, hwmock, conf=None, built=True):
    helper, calls, root = dh
    for name in ("FIRMAE_HWMOCK", "FIRMAE_HWMOCK_CONF", "FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT"):
        monkeypatch.delenv(name, raising=False)
    if hwmock is not None:
        monkeypatch.setenv("FIRMAE_HWMOCK", hwmock)
    if conf is not None:
        monkeypatch.setenv("FIRMAE_HWMOCK_CONF", str(conf))
    if built:
        (root / "binaries").mkdir(exist_ok=True)
        (root / "binaries" / "libhwmock.so.mipsel").write_bytes(b"\x7fELF")
    helper._run_core("-d", "auto", "/fw/x.bin", "docker0_x")
    return calls, root


@pytest.mark.parametrize("value", [None, "", "0"])
def test_hwmock_off_changes_nothing(dh, monkeypatch, value):
    calls, _ = hwmock_run(dh, monkeypatch, value, built=False)
    assert "-e" not in calls[0]


def test_hwmock_on_is_passed_by_name(dh, monkeypatch):
    calls, _ = hwmock_run(dh, monkeypatch, "1")
    run = calls[0]
    assert run[4:6] == ["-e", "FIRMAE_HWMOCK"] and "FIRMAE_HWMOCK_CONF" not in " ".join(run)


def test_hwmock_conf_inside_the_repo_becomes_the_container_path(dh, monkeypatch):
    helper, _, root = dh
    (root / "conf").mkdir()
    (root / "conf" / "my.conf").write_text("/dev/watchdog* watchdog\n")
    calls, _ = hwmock_run(dh, monkeypatch, "1", conf=root / "conf" / "my.conf")
    run = calls[0]
    assert run[4:8] == ["-e", "FIRMAE_HWMOCK", "-e", "FIRMAE_HWMOCK_CONF=/work/FirmAE/conf/my.conf"]
    assert run.index("fcore") > 7 and all(isinstance(a, str) for a in run)


def test_hwmock_conf_is_ignored_when_hwmock_is_off(dh, monkeypatch, tmp_path_factory):
    outside = tmp_path_factory.mktemp("o") / "x.conf"
    outside.write_text("")
    calls, _ = hwmock_run(dh, monkeypatch, None, conf=outside, built=False)
    assert "-e" not in calls[0]


@pytest.mark.parametrize("value", ["2", "yes", "true", "1 ", "01"])
def test_hwmock_invalid_value_is_refused_before_a_container_starts(dh, monkeypatch, value):
    helper, calls, _ = dh
    mod = _mod(helper)
    with pytest.raises(mod["DockerSetupError"], match="FIRMAE_HWMOCK must be 0 or 1"):
        hwmock_run(dh, monkeypatch, value)
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


def test_hwmock_without_the_built_library_gives_the_build_hint(dh, monkeypatch):
    helper, calls, _ = dh
    mod = _mod(helper)
    with pytest.raises(mod["DockerSetupError"], match=r"make -C sources/libhwmock install"):
        hwmock_run(dh, monkeypatch, "1", built=False)
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


def test_hwmock_conf_outside_the_repo_is_refused(dh, monkeypatch, tmp_path_factory):
    helper, calls, _ = dh
    mod = _mod(helper)
    outside = tmp_path_factory.mktemp("o") / "x.conf"
    outside.write_text("/dev/watchdog* watchdog\n")
    with pytest.raises(mod["DockerSetupError"], match="outside the FirmAE directory"):
        hwmock_run(dh, monkeypatch, "1", conf=outside)
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


def test_hwmock_conf_symlink_out_of_the_repo_and_dotdot_are_refused(dh, monkeypatch, tmp_path_factory):
    helper, _, root = dh
    mod = _mod(helper)
    outside = tmp_path_factory.mktemp("o") / "x.conf"
    outside.write_text("")
    try:
        (root / "link.conf").symlink_to(outside)
    except OSError:
        pytest.skip("no symlinks")
    for conf in (root / "link.conf", str(root) + "/../" + outside.parent.name + "/x.conf"):
        with pytest.raises(mod["DockerSetupError"], match="outside"):
            hwmock_run(dh, monkeypatch, "1", conf=conf)


def test_hwmock_conf_must_be_a_file(dh, monkeypatch):
    helper, _, root = dh
    mod = _mod(helper)
    (root / "d").mkdir()
    with pytest.raises(mod["DockerSetupError"], match="not a regular file"):
        hwmock_run(dh, monkeypatch, "1", conf=root / "d")
    with pytest.raises(mod["DockerSetupError"]):
        hwmock_run(dh, monkeypatch, "1", conf=root / "missing.conf")


def test_hwmock_setting_error_stops_main_before_any_container(dh, monkeypatch, repo_root):
    helper, calls, root = dh
    mod = _mod(helper)
    monkeypatch.setenv("FIRMAE_HWMOCK", "2")
    monkeypatch.chdir(root)
    monkeypatch.setattr(mod["sys"], "argv", ["docker-helper.py", "-ec", "b", "/fw/x.bin"])
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    assert e.value.code == 1
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


# ---------------------------------------------------------- pipeline that ends without a result

def test_check_result_stops_when_the_pipeline_ended_without_a_result(dh, monkeypatch):
    """Measured in Docker mode: makeImage.sh failed, no result file was written and
    docker-helper waited the full 2400 s. Now it stops once run.sh is gone."""
    helper, calls, root = dh
    mod = _mod(helper)
    seen = []

    def gone(argv, *a, **kw):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 1)
    monkeypatch.setattr(mod["sp"], "run", gone)
    assert helper.check_result("docker0_x", 9, True, since=time.time()) is None
    assert seen and seen[0] == ["docker", "exec", "docker0_x", "pgrep", "-f", "python3 -m firmae"]
    assert len(seen) == 1                       # stopped at the first check


def test_check_result_reads_a_result_written_just_before_the_pipeline_ended(dh, monkeypatch):
    helper, calls, root = dh
    mod = _mod(helper)
    d = root / "scratch" / "9"
    d.mkdir()

    def gone(argv, *a, **kw):
        (d / "result").write_text("true")       # finished between the two looks
        return subprocess.CompletedProcess(argv, 1)
    monkeypatch.setattr(mod["sp"], "run", gone)
    assert helper.check_result("docker0_x", 9, True, since=time.time() - 5) is True


@pytest.mark.parametrize("outcome", [0, 2, "oserror", "timeout"])
def test_pipeline_running_is_assumed_when_unknown(dh, monkeypatch, outcome):
    helper, calls, root = dh
    mod = _mod(helper)

    def run(argv, *a, **kw):
        if outcome == "oserror":
            raise OSError("no docker")
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(argv, 60)
        return subprocess.CompletedProcess(argv, outcome)
    monkeypatch.setattr(mod["sp"], "run", run)
    assert helper.pipeline_running("docker0_x") is True


def test_check_result_keeps_waiting_while_the_pipeline_runs(dh, monkeypatch):
    helper, calls, root = dh
    helper_mod = _mod(helper)
    n = []
    monkeypatch.setattr(helper, "pipeline_running", lambda name: (n.append(1), True)[1])
    assert helper.check_result("docker0_x", 9, True, since=time.time()) is None
    assert len(n) == 2400 // helper.PIPELINE_CHECK_SECONDS


@pytest.mark.parametrize("mode, result, reported", [
    ("-c", None, "gave up waiting for scratch/5/result"),
    ("-a", "true", "gave up waiting for scratch/5/analysis_log/result")])
def test_giving_up_on_a_running_pipeline_is_a_timeout(dh, clean_env, caplog, mode, result, reported):
    helper, _, root = dh
    (root / "images").mkdir()
    (root / "images" / "5.tar.gz").write_text("x")
    (root / "scratch" / "5").mkdir()
    if result:
        (root / "scratch" / "5" / "result").write_text(result)
        os.utime(root / "scratch" / "5" / "result", (time.time() + 60,) * 2)
    clean_env.setattr(_mod(helper)["util"], "get_iid", lambda path, ip: 5)
    clean_env.setenv("FIRMAE_TIMEOUT_ANALYSIS_STEP", "1")      # not 75600 rounds
    assert helper._run_core(mode, "b", "/fw/x.bin", "docker0_x") == ("docker0_x", 124)
    assert caplog.messages[-1] == "[-] docker0_x: exit 124 (TIMEOUT): %s (log: scratch/5/x.bin.log)" % reported


# ---------------------------------------------------------- container privileges (SECURITY.md S7)

def run_argv_of(dh, monkeypatch, privileged):
    helper, calls, _ = dh
    for name in ("FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT", "FIRMAE_DOCKER_PRIVILEGED"):
        monkeypatch.delenv(name, raising=False)
    if privileged is not None:
        monkeypatch.setenv("FIRMAE_DOCKER_PRIVILEGED", privileged)
    helper._run_core("-d", "auto", "/fw dir/x.bin", "docker0_x")
    return calls[0], helper.firmae_root


def default_argv(root):
    """The whole `docker run` command line with every option unset. Spelled out
    on purpose: an added mount, capability, device or namespace flag must show up
    here (SECURITY.md S7)."""
    return ["docker", "run", "-dit", "--rm", "--label", "org.firmae.managed=true",
            "-v", root + ":/work/FirmAE:ro", "-v", "/fw dir:/work/firmwares:ro",
            "-v", root + "/scratch:/work/FirmAE/scratch:rw",
            "-v", root + "/images:/work/FirmAE/images:rw",
            "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--cap-add", "SYS_PTRACE",
            "--cap-drop", "NET_BIND_SERVICE", "--cap-drop", "AUDIT_WRITE",
            "--security-opt", "no-new-privileges", "--device", "/dev/net/tun",
            "--label", "org.firmae.loop=5", "--env", "FIRMAE_LOOP_MINOR=5",
            "--device-cgroup-rule", "b 7:5 rmw",      # one loop minor, never a whole major
            "--name", "docker0_x", "fcore"]


def test_default_run_argv_is_exactly_the_narrowed_set(dh, clean_env):
    run, root = run_argv_of(dh, clean_env, None)
    assert run == default_argv(root)


@pytest.mark.parametrize("value", ["0", "", "yes", "true"])
def test_no_implicit_privileged_mode(dh, monkeypatch, value):
    run, _ = run_argv_of(dh, monkeypatch, value)
    assert "--privileged=true" not in run and "/dev:/dev" not in run


def test_privileged_mode_is_refused(dh, monkeypatch):
    with pytest.raises(_mod(dh[0])["DockerSetupError"], match="PRIVILEGED"):
        run_argv_of(dh, monkeypatch, "1")
    assert not dh[1]


@pytest.mark.parametrize("privileged", [None, "0"])
def test_env_names_come_right_after_run(dh, monkeypatch, privileged):
    helper, calls, _ = dh
    monkeypatch.delenv("FIRMAE_DB_PASSWORD", raising=False)
    monkeypatch.delenv("FIRMAE_DOCKER_PRIVILEGED", raising=False)
    if privileged:
        monkeypatch.setenv("FIRMAE_DOCKER_PRIVILEGED", privileged)
    monkeypatch.setenv("FIRMAE_DB_PORT", "5434")
    helper._run_core("-d", "auto", "/fw/x.bin", "docker0_x")
    assert calls[0][4:6] == ["-e", "FIRMAE_DB_PORT"]


# ---------------------------------------------------------- AppArmor (docker-default denies mount)

@pytest.mark.parametrize("daemon, setting, expected", [
    (False, None, []), (None, None, []), (False, "unconfined", []),
    (True, "unconfined", ["--security-opt", "apparmor=unconfined"]),
])
def test_apparmor_flags(dh, daemon, setting, expected):
    assert _mod(dh[0])["apparmor_flags"](daemon, setting) == expected


@pytest.mark.parametrize("setting", [None, "", "1", "yes", "Unconfined", "unconfined "])
def test_apparmor_without_an_explicit_opt_in_refuses_with_a_clear_message(dh, setting):
    mod = _mod(dh[0])
    with pytest.raises(mod["DockerSetupError"]) as e:
        mod["apparmor_flags"](True, setting)
    assert "FIRMAE_DOCKER_APPARMOR=unconfined" in str(e.value)


@pytest.mark.parametrize("out, expected", [
    (b'["name=seccomp,profile=builtin","name=cgroupns"]', False),
    (b'["name=apparmor","name=seccomp,profile=builtin"]', True),
    (b'null', None), (b'not json', None), (b'{"a": 1}', None),
])
def test_daemon_has_apparmor_parses_docker_info(dh, monkeypatch, out, expected):
    mod = _mod(dh[0])
    seen = []
    monkeypatch.setattr(mod["sp"], "check_output", lambda argv, **kw: (seen.append(argv), out)[1])
    assert mod["daemon_has_apparmor"]() is expected
    assert seen == [["docker", "info", "--format", "{{json .SecurityOptions}}"]]


def test_daemon_has_apparmor_when_docker_fails_is_unknown(dh, monkeypatch):
    mod = _mod(dh[0])

    def boom(argv, **kw):
        raise OSError("no docker")
    monkeypatch.setattr(mod["sp"], "check_output", boom)
    assert mod["daemon_has_apparmor"]() is None


def test_apparmor_host_cannot_override_privilege_policy(dh, monkeypatch):
    helper, calls, root = dh
    helper.daemon_apparmor = True
    for name in ("FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT", "FIRMAE_DOCKER_PRIVILEGED"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FIRMAE_DOCKER_APPARMOR", "unconfined")
    helper._run_core("-d", "auto", "/fw/x.bin", "docker0_x")
    run = calls[0]
    assert run[-5:] == ["--security-opt", "apparmor=unconfined", "--name", "docker0_x", "fcore"]
    calls.clear()
    monkeypatch.setenv("FIRMAE_DOCKER_PRIVILEGED", "1")
    with pytest.raises(_mod(helper)["DockerSetupError"], match="PRIVILEGED"):
        helper._run_core("-d", "auto", "/fw/x.bin", "docker0_x")
    assert not calls


def test_apparmor_host_without_opt_in_does_not_start_a_container(dh, monkeypatch, tmp_path):
    helper, calls, root = dh
    mod = _mod(helper)
    helper.daemon_apparmor = True
    monkeypatch.delenv("FIRMAE_DOCKER_APPARMOR", raising=False)
    monkeypatch.delenv("FIRMAE_DOCKER_PRIVILEGED", raising=False)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    assert mod["runner"]((0, helper, "-c", "b", str(fw))) == 1
    assert calls == []


# ---------------------------------------------------------- stopping (loop devices are the kernel's)

def test_stop_core_terminates_the_pipeline_releases_loops_then_stops(dh, monkeypatch):
    helper, calls, _ = dh
    answers = iter([0, 0, 0, 1, 0])                # signalled; running, running, gone; released
    monkeypatch.setattr(_mod(helper)["sp"], "run", lambda argv, **kw: (
        calls.append(argv), subprocess.CompletedProcess(argv, next(answers)))[1])
    helper.stop_core("docker0_x")
    assert calls == [
        ["docker", "exec", "docker0_x", "bash", "-c", firmae.STOP_PIPELINE],
    ] + 3 * [["docker", "exec", "docker0_x", "pgrep", "-f", "python3 -m firmae"]] + [
        ["docker", "exec", "docker0_x", "bash", "-c",
         "cd /work/FirmAE && source ./firmae.config && release_container_loops"],
        ["docker", "stop", "docker0_x"],
    ]


@pytest.mark.linux
def test_stop_core_reaches_a_shell_that_waits_for_its_foreground_tool(dh, monkeypatch, tmp_path):
    """run_mode.sh runs run.sh, analyses_all.sh and debug.py in the foreground:
    bash runs its TERM trap only after they ended. `docker exec` is replaced by
    running the command here; pgrep and pkill are stubs that name our process."""
    helper, _, _ = dh
    popen = subprocess.Popen
    p = popen(["bash", "-c", "trap 'exit 143' TERM; echo ready; sleep 60; exit 0"],
              stdout=subprocess.PIPE, start_new_session=True)
    try:
        assert p.stdout.readline() == b"ready\n"
        (tmp_path / "bin").mkdir()
        for name, body in (("pgrep", "echo %d" % p.pid), ("pkill", "kill -TERM %d" % p.pid)):
            (tmp_path / "bin" / name).write_text("#!/bin/sh\n%s\n" % body)
            (tmp_path / "bin" / name).chmod(0o755)
        env = dict(os.environ, PATH="%s:%s" % (tmp_path / "bin", os.environ["PATH"]))

        waited = []

        def run(argv, **kw):
            assert argv[:3] == ["docker", "exec", "docker0_x"]
            local = argv[3:]
            if "release_container_loops" in local[-1]:
                return subprocess.CompletedProcess(argv, 0)
            if local[0] == "pgrep":
                waited.append(1)
                return subprocess.CompletedProcess(argv, 1)
            with popen(local, env=env, stdout=subprocess.DEVNULL, start_new_session=True) as q:
                return subprocess.CompletedProcess(argv, q.wait(10))
        monkeypatch.setattr(_mod(helper)["sp"], "run", run)
        helper.stop_core("docker0_x")
        assert waited == [1]                       # a pipeline was found and signalled
        assert p.wait(timeout=10) == 143
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        p.stdout.close()


def test_stop_core_without_a_running_pipeline_does_not_wait(dh, monkeypatch):
    helper, calls, _ = dh
    mod = _mod(helper)
    real_run = subprocess.run

    def run(argv, *a, **kw):
        if argv[:1] == ["docker"]:
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 1 if firmae.STOP_PIPELINE in argv else 0)
        return real_run(argv, *a, **kw)
    monkeypatch.setattr(mod["sp"], "run", run)
    helper.stop_core("docker0_x")
    assert not [c for c in calls if "pgrep" in c]
    assert calls[-1] == ["docker", "stop", "docker0_x"]


def test_stop_core_still_stops_when_docker_exec_fails(dh, monkeypatch):
    helper, calls, _ = dh
    mod = _mod(helper)

    def run(argv, *a, **kw):
        raise OSError("docker exec failed")
    monkeypatch.setattr(mod["sp"], "run", run)
    helper.stop_core("docker0_x")
    assert calls[-1] == ["docker", "stop", "docker0_x"]


# ---------------------------------------------------------- FIRMAE_MAX_PARALLEL, docker limits, FIRMAE_QEMU_*

LIMIT_VARS = ("FIRMAE_MAX_PARALLEL", "FIRMAE_DOCKER_MEMORY", "FIRMAE_DOCKER_CPUS",
              "FIRMAE_DOCKER_PIDS", "FIRMAE_QEMU_MEM_MAX", "FIRMAE_QEMU_CPU_QUOTA",
              "FIRMAE_QEMU_TASKS_MAX", "FIRMAE_HWMOCK", "FIRMAE_DOCKER_PRIVILEGED",
              "FIRMAE_DOCKER_APPARMOR", "FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT",
              "FIRMAE_DOCKER_DB_HOST")


@pytest.fixture
def clean_env(monkeypatch):
    for name in LIMIT_VARS:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_max_parallel_is_read_from_the_shared_settings(dh):
    """Which values are good or bad: test_settings.py"""
    mod = _mod(dh[0])
    read = mod["settings"].max_parallel
    assert mod["read_setting"](read, {"FIRMAE_MAX_PARALLEL": "8"}) == 8
    with pytest.raises(mod["DockerSetupError"], match=r"^FIRMAE_MAX_PARALLEL must be a whole number from 1 to "
                       r"1024 \(or unset/0 for no limit\), not '1025'\Z"):
        mod["read_setting"](read, {"FIRMAE_MAX_PARALLEL": "1025"})


@pytest.mark.parametrize("env, expected", [
    ({}, []),
    ({"FIRMAE_DOCKER_MEMORY": ""}, []),
    ({"FIRMAE_DOCKER_MEMORY": "2g"}, ["--memory", "2g", "--memory-swap", "2g"]),
    ({"FIRMAE_DOCKER_MEMORY": "512M"}, ["--memory", "512M", "--memory-swap", "512M"]),
    ({"FIRMAE_DOCKER_MEMORY": "6291456"}, ["--memory", "6291456", "--memory-swap", "6291456"]),
    ({"FIRMAE_DOCKER_MEMORY": "6144k"}, ["--memory", "6144k", "--memory-swap", "6144k"]),
    ({"FIRMAE_DOCKER_MEMORY": "6M"}, ["--memory", "6M", "--memory-swap", "6M"]),
    ({"FIRMAE_DOCKER_MEMORY": "9999999999k"}, ["--memory", "9999999999k", "--memory-swap", "9999999999k"]),
    ({"FIRMAE_DOCKER_CPUS": "2"}, ["--cpus", "2"]),
    ({"FIRMAE_DOCKER_CPUS": "1.5"}, ["--cpus", "1.5"]),
    ({"FIRMAE_DOCKER_CPUS": "0.25"}, ["--cpus", "0.25"]),
    ({"FIRMAE_DOCKER_CPUS": "999.99"}, ["--cpus", "999.99"]),
    ({"FIRMAE_DOCKER_PIDS": "512"}, ["--pids-limit", "512"]),
    ({"FIRMAE_DOCKER_PIDS": "999999"}, ["--pids-limit", "999999"]),
    ({"FIRMAE_DOCKER_MEMORY": "3g", "FIRMAE_DOCKER_CPUS": "2", "FIRMAE_DOCKER_PIDS": "100"},
     ["--memory", "3g", "--memory-swap", "3g", "--cpus", "2", "--pids-limit", "100"]),
])
def test_docker_limit_args_accepts(dh, env, expected):
    assert _mod(dh[0])["docker_limit_args"](env) == expected


@pytest.mark.parametrize("name, value", [
    ("FIRMAE_DOCKER_MEMORY", "0"), ("FIRMAE_DOCKER_MEMORY", "01g"), ("FIRMAE_DOCKER_MEMORY", "-1g"),
    ("FIRMAE_DOCKER_MEMORY", "2gb"), ("FIRMAE_DOCKER_MEMORY", "2t"), ("FIRMAE_DOCKER_MEMORY", "g"),
    ("FIRMAE_DOCKER_MEMORY", "12345678901"), ("FIRMAE_DOCKER_MEMORY", "2g "),
    ("FIRMAE_DOCKER_MEMORY", "2g\n"), ("FIRMAE_DOCKER_MEMORY", "1.5g"),
    ("FIRMAE_DOCKER_MEMORY", "2g --privileged"), ("FIRMAE_DOCKER_MEMORY", "\u0662g"),
    # below Docker's minimum of 6 MiB
    ("FIRMAE_DOCKER_MEMORY", "1"), ("FIRMAE_DOCKER_MEMORY", "1k"), ("FIRMAE_DOCKER_MEMORY", "5m"),
    ("FIRMAE_DOCKER_MEMORY", "6143K"), ("FIRMAE_DOCKER_MEMORY", "6291455"),
    ("FIRMAE_DOCKER_CPUS", "0"), ("FIRMAE_DOCKER_CPUS", "0.0"), ("FIRMAE_DOCKER_CPUS", "0.00"),
    ("FIRMAE_DOCKER_CPUS", "1000"), ("FIRMAE_DOCKER_CPUS", "1.234"), ("FIRMAE_DOCKER_CPUS", "-1"),
    ("FIRMAE_DOCKER_CPUS", ".5"), ("FIRMAE_DOCKER_CPUS", "1."), ("FIRMAE_DOCKER_CPUS", "1e1"),
    ("FIRMAE_DOCKER_CPUS", "2\n"),
    ("FIRMAE_DOCKER_PIDS", "0"), ("FIRMAE_DOCKER_PIDS", "1000000"), ("FIRMAE_DOCKER_PIDS", "-1"),
    ("FIRMAE_DOCKER_PIDS", "05"), ("FIRMAE_DOCKER_PIDS", "5k"), ("FIRMAE_DOCKER_PIDS", "5\n"),
])
def test_docker_limit_args_rejects(dh, name, value):
    mod = _mod(dh[0])
    with pytest.raises(mod["DockerSetupError"], match=name):
        mod["docker_limit_args"]({name: value})


@pytest.mark.parametrize("value", [None, ""])
def test_no_limit_variables_leave_the_run_argv_unchanged(dh, clean_env, value):
    helper, calls, root = dh
    if value is not None:
        for name in LIMIT_VARS[1:4]:               # FIRMAE_DOCKER_MEMORY, _CPUS, _PIDS
            clean_env.setenv(name, value)
    helper._run_core("-d", "auto", "/fw dir/x.bin", "docker0_x")
    assert calls[0] == default_argv(str(root))


def test_docker_limits_sit_before_the_container_name(dh, clean_env):
    helper, calls, _ = dh
    clean_env.setenv("FIRMAE_DOCKER_MEMORY", "3g")
    clean_env.setenv("FIRMAE_DOCKER_CPUS", "1.5")
    clean_env.setenv("FIRMAE_DOCKER_PIDS", "400")
    helper._run_core("-d", "auto", "/fw/x.bin", "docker0_x")
    run = calls[0]
    assert run[-11:] == ["--memory", "3g", "--memory-swap", "3g", "--cpus", "1.5",
                         "--pids-limit", "400", "--name", "docker0_x", "fcore"]
    assert run.index("--pids-limit") < run.index("--name") < run.index("fcore") == len(run) - 1
    assert run[:4] == ["docker", "run", "-dit", "--rm"] and all(isinstance(a, str) for a in run)


def test_docker_limits_cannot_enable_privileged_mode(dh, clean_env):
    helper, calls, _ = dh
    clean_env.setenv("FIRMAE_DOCKER_PRIVILEGED", "1")
    clean_env.setenv("FIRMAE_DOCKER_PIDS", "400")
    with pytest.raises(_mod(helper)["DockerSetupError"], match="PRIVILEGED"):
        helper._run_core("-d", "auto", "/fw/x.bin", "docker0_x")
    assert not calls


def test_limit_and_qemu_variables_are_never_passed_into_the_container(dh):
    helper = dh[0]
    names = set(type(helper).PASSED_ENV)
    assert not names & set(LIMIT_VARS[:7])      # MAX_PARALLEL, DOCKER_*, QEMU_*
    assert not any(n.startswith("FIRMAE_QEMU_") for n in names)


def test_invalid_docker_limit_starts_no_container(dh, clean_env):
    helper, calls, _ = dh
    mod = _mod(helper)
    clean_env.setenv("FIRMAE_DOCKER_MEMORY", "lots")
    with pytest.raises(mod["DockerSetupError"], match="FIRMAE_DOCKER_MEMORY"):
        helper._run_core("-d", "auto", "/fw/x.bin", "docker0_x")
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


@pytest.mark.parametrize("mode", ["-ec", "-ea", "-er", "-ed"])
@pytest.mark.parametrize("name, value", [
    ("FIRMAE_MAX_PARALLEL", "abc"), ("FIRMAE_MAX_PARALLEL", "1025"),
    ("FIRMAE_DOCKER_MEMORY", "0"), ("FIRMAE_DOCKER_MEMORY", "5m"),
    ("FIRMAE_DOCKER_CPUS", "0"), ("FIRMAE_DOCKER_PIDS", "x"),
    ("FIRMAE_QEMU_MEM_MAX", "2G"), ("FIRMAE_QEMU_CPU_QUOTA", "100"), ("FIRMAE_QEMU_TASKS_MAX", "50"),
    ("FIRMAE_DOCKER_DB_HOST", "/var/run/postgresql"),
])
def test_bad_setting_exits_1_before_any_docker_call(dh, clean_env, mode, name, value):
    helper, calls, root = dh
    mod = _mod(helper)
    clean_env.setenv(name, value)
    clean_env.chdir(root)
    argv = ["docker-helper.py", mode] + (["b", "/fw/x.bin"] if mode in ("-ec", "-ea") else ["/fw/x.bin"])
    clean_env.setattr(mod["sys"], "argv", argv)
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    assert e.value.code == 1
    assert calls == []


def test_qemu_limits_are_refused_with_a_hint(dh):
    mod = _mod(dh[0])
    with pytest.raises(mod["DockerSetupError"]) as e:
        mod["refuse_host_only_limits"]({"FIRMAE_QEMU_MEM_MAX": "2G", "FIRMAE_QEMU_TASKS_MAX": "9"})
    msg = str(e.value)
    assert "FIRMAE_QEMU_MEM_MAX" in msg and "FIRMAE_QEMU_TASKS_MAX" in msg
    assert "host-mode only" in msg and "FIRMAE_DOCKER_MEMORY/CPUS/PIDS" in msg
    mod["refuse_host_only_limits"]({})
    mod["refuse_host_only_limits"]({"FIRMAE_QEMU_MEM_MAX": "", "FIRMAE_QEMU_CPU_QUOTA": ""})


def _pool_size(dh, clean_env, n_firmwares, cpus, cap):
    helper, calls, root = dh
    mod = _mod(helper)
    lst = root / "fw.list"
    files = []
    for i in range(n_firmwares):
        f = root / ("x%d.bin" % i)
        f.write_text("x")
        files.append(f)
    lst.write_text("".join("b,%s\n" % f for f in files))
    sizes = []

    class Pool:
        def __init__(self, n, initializer):
            sizes.append(n)

        def apply_async(self, fn, args):
            class R:
                def get(self):
                    return 0
            return R()

        def close(self):
            pass

        def join(self):
            pass
    clean_env.setattr(mod["mp"], "Pool", Pool)
    clean_env.setattr(mod["mp"], "cpu_count", lambda: cpus)
    if cap is not None:
        clean_env.setenv("FIRMAE_MAX_PARALLEL", cap)
    clean_env.chdir(root)
    clean_env.setattr(mod["sys"], "argv", ["docker-helper.py", "-ec", "b", str(lst)])
    mod["main"]()
    return sizes


@pytest.mark.parametrize("n_fw, cpus, cap, expected", [
    (10, 8, None, 8),      # unset: today's behaviour
    (10, 8, "", 8),
    (10, 8, "0", 8),
    (10, 8, "3", 3),       # cap below both
    (10, 8, "8", 8),
    (10, 8, "1024", 8),    # cap above cpus does not raise it
    (2, 8, "5", 2),        # fewer firmwares than the cap
    (2, 8, "1", 1),
])
def test_pool_size_is_min_of_cpus_firmwares_and_cap(dh, clean_env, n_fw, cpus, cap, expected):
    assert _pool_size(dh, clean_env, n_fw, cpus, cap) == [expected]


# ---------------------------------------------------------- loop device: probe, reservation, lock

@pytest.fixture
def loops(repo_root):
    """The module with its real available_loop (the dh fixture replaces it)."""
    spec = importlib.util.spec_from_file_location("loops", repo_root / "docker-helper.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_available_loop_hands_the_reserved_minors_to_the_probe(loops, monkeypatch):
    calls = []
    answers = iter(["5\n\n7 --privileged\n12\n", "6\n"])

    def fake(argv, **kwargs):
        calls.append(argv)
        return next(answers)
    monkeypatch.setattr(loops.sp, "check_output", fake)
    assert loops.available_loop() == "6"
    assert calls[0][:3] == ["docker", "ps", "-a"] and "label=org.firmae.loop" in calls[0]
    assert calls[1] == [
        "docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--device", "/dev/loop-control:rw", "--entrypoint", "python3", "fcore",
        "-I", "-c", loops.LOOP_PROBE_SCRIPT, "5", "12"]


@pytest.mark.parametrize("answer", ["", "5\n", "05\n", "7:6\n", "6\n7\n", "-1\n", "6 rmw\n"])
def test_unusable_probe_answer_is_refused(loops, monkeypatch, answer):
    answers = iter(["5\n", answer])               # 5 is reserved
    monkeypatch.setattr(loops.sp, "check_output", lambda argv, **kw: next(answers))
    with pytest.raises(loops.DockerSetupError, match="No unused Docker loop device"):
        loops.available_loop()


@pytest.mark.parametrize("failing", ["ps", "run"])
@pytest.mark.parametrize("error", [OSError("no docker"), subprocess.TimeoutExpired("docker", 30),
                                   subprocess.CalledProcessError(125, "docker")])
def test_probe_failure_starts_no_container_and_releases_the_lock(loops, monkeypatch, tmp_path, failing, error):
    fcntl = pytest.importorskip("fcntl")
    calls = []

    def fake(argv, **kwargs):
        calls.append(argv)
        if argv[1] == failing:
            raise error
        return ""
    monkeypatch.setattr(loops.sp, "check_output", lambda *a, **kw: b"")
    helper = loops.docker_helper(str(tmp_path))
    helper.daemon_apparmor = False
    monkeypatch.setattr(loops.sp, "check_output", fake)
    with pytest.raises(loops.DockerSetupError, match="Cannot inspect free loop devices"):
        helper.start_container([], "/fw", "docker0_x")
    assert not [c for c in calls if "-dit" in c]
    fd = os.open(str(tmp_path), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)      # raises if still held
    finally:
        os.close(fd)


def test_lock_covers_the_choice_of_the_device_and_the_label(loops, monkeypatch, tmp_path):
    """Two workers: without the lock both see the same free device, because the
    label that reserves it appears only with the container."""
    pytest.importorskip("fcntl")
    import threading
    published = []

    def fake(argv, **kwargs):
        if argv[:3] == ["docker", "ps", "-a"]:
            return "".join(m + "\n" for m in published)
        if "-dit" in argv:
            label = [a for a in argv if a.startswith("org.firmae.loop=")]
            time.sleep(0.2)                        # the container takes a while to appear
            published.append(label[0].split("=")[1])
            return b""
        if argv[:2] == ["docker", "run"]:          # the probe: highest unreserved of 0..7
            return "%d\n" % max(set(range(8)) - set(map(int, argv[argv.index("-c") + 2:])))
        return b""
    monkeypatch.setattr(loops.sp, "check_output", fake)
    helper = loops.docker_helper(str(tmp_path))
    helper.daemon_apparmor = False
    workers = [threading.Thread(target=helper.start_container, args=([], "/fw", "docker%d_x" % i))
               for i in range(3)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(30)
    assert published == ["7", "6", "5"]


def run_probe(loops, monkeypatch, capsys, tmp_path, devices, reserved=(), exists=(), error=None):
    """Execute LOOP_PROBE_SCRIPT against a fake /sys/block. `devices` maps a
    minor to "idle", "bound" or the content of its dev file; `exists` are minors
    the kernel refuses with EEXIST. Returns (printed answer, minors added)."""
    fcntl = pytest.importorskip("fcntl")
    import errno
    import sys
    block = tmp_path / "block"
    block.mkdir()
    (block / "sda").mkdir()
    for n, state in devices.items():
        d = block / ("loop%d" % n)
        d.mkdir()
        (d / "dev").write_text((state if ":" in state else "7:%d" % n) + "\n")
        if state == "bound":
            (d / "loop").mkdir()
    (tmp_path / "loop-control").write_text("")
    added = []

    def ioctl(fd, request, arg):
        assert request == 0x4C80                   # LOOP_CTL_ADD
        if error:
            raise error
        if arg in exists:
            raise OSError(errno.EEXIST, "exists")
        added.append(arg)
        return arg
    monkeypatch.setattr(fcntl, "ioctl", ioctl)
    monkeypatch.setattr(sys, "argv", ["-c"] + [str(n) for n in reserved])
    script = loops.LOOP_PROBE_SCRIPT.replace("/sys/block", str(block)) \
        .replace("/dev/loop-control", str(tmp_path / "loop-control"))
    try:
        exec(compile(script, "probe", "exec"), {"__name__": "__main__"})
    except SystemExit as e:
        if e.code:
            raise
    return capsys.readouterr().out, added


@pytest.mark.parametrize("devices, reserved, exists, answer, added", [
    # the highest free device: the host's losetup and snapd take the lowest
    ({0: "bound", 1: "idle", 2: "idle", 10: "idle"}, [], [], "10\n", []),
    ({0: "idle", 1: "idle", 2: "idle"}, [2], [], "1\n", []),
    ({0: "idle", 1: "idle", 2: "bound"}, [1], [], "0\n", []),
    # every idle device is reserved: the kernel would not add one by itself
    ({0: "idle", 1: "idle"}, [0, 1], [], "2\n", [2]),
    ({0: "bound", 1: "idle"}, [1], [], "2\n", [2]),
    ({0: "bound", 1: "bound"}, [], [], "2\n", [2]),
    ({}, [], [], "0\n", [0]),
    ({0: "idle"}, [0, 1, 2], [], "3\n", [3]),         # a label whose device is gone
    ({0: "idle"}, [0], [1, 2], "3\n", [3]),           # somebody else adds devices as well
    # bounded: nothing at or above LIMIT is ever added
    ({4095: "bound"}, [], [], "", []),
    ({3: "bound", 5000: "bound"}, [], [], "4\n", [4]),
])
def test_loop_probe_picks_or_adds_a_device(loops, monkeypatch, capsys, tmp_path,
                                           devices, reserved, exists, answer, added):
    assert run_probe(loops, monkeypatch, capsys, tmp_path, devices, reserved, exists) == (answer, added)


def test_loop_probe_does_not_add_devices_whose_minor_is_shifted(loops, monkeypatch, capsys, tmp_path):
    with pytest.raises(SystemExit, match="max_part"):      # loop1 is 7:16
        run_probe(loops, monkeypatch, capsys, tmp_path, {0: "bound", 1: "7:16"})


def test_loop_probe_reports_a_refused_ioctl(loops, monkeypatch, capsys, tmp_path):
    with pytest.raises(PermissionError):
        run_probe(loops, monkeypatch, capsys, tmp_path, {0: "bound"}, error=PermissionError(1, "no"))


def test_symlink_output_never_mounted_read_write(dh):
    helper, calls, root = dh
    (root / "images").symlink_to(root / "scratch")
    with pytest.raises(_mod(helper)["DockerSetupError"], match="symlink"):
        helper.run_argv([], "/fw", "sample")
    assert not calls


# ---------------------------------------------------------- only FirmAE's containers

@pytest.fixture
def cli(dh, monkeypatch, repo_root):
    """main() with the given arguments; returns its exit status."""
    helper, _, root = dh
    mod = _mod(helper)
    monkeypatch.chdir(root)

    def run(*args):
        monkeypatch.setattr(mod["sys"], "argv", ["docker-helper.py", *args])
        try:
            mod["main"]()
        except SystemExit as e:
            return e.code
        return 0
    return run


def docker_ps(calls, ours):
    """`docker ps` of a host with other containers; like the real one it obeys --filter."""
    def fake(argv, **kw):
        calls.append(argv)
        if argv[:2] == ["docker", "ps"]:
            names = list(ours)
            if "label=org.firmae.managed=true" not in argv:
                names.append("somebody_elses_db")
            if "{{.Names}}" in argv:
                return "".join(n + "\n" for n in names).encode()
            return ("CONTAINER ID   IMAGE   NAMES\n" + "".join("abc   img   %s\n" % n for n in names)).encode()
        return b"out\n"
    return fake


@pytest.mark.parametrize("option, value, ran", [
    ("-c", "id; ls", [["exec", "NAME", "bash", "-c", "id; ls"]]),
    ("-s", "/x/a.sh", [["cp", "/x/a.sh", "NAME:/"], ["exec", "NAME", "/a.sh"]])])
def test_commands_run_in_firmae_containers_only(dh, cli, monkeypatch, capsys, option, value, ran):
    helper, calls, _ = dh
    monkeypatch.setattr(_mod(helper)["sp"], "check_output", docker_ps(calls, ["docker1_b", "docker0_a"]))
    assert cli(option, value) == 0
    assert [c[1:] for c in calls if c[1] in ("exec", "cp")] == [
        [a.replace("NAME", name) for a in argv] for name in ("docker0_a", "docker1_b") for argv in ran]
    assert capsys.readouterr().out == "docker0_a\nout\n\ndocker1_b\nout\n\n"


@pytest.mark.parametrize("option", ["-c", "-s"])
def test_commands_without_a_firmae_container_say_so(dh, cli, monkeypatch, caplog, option):
    helper, calls, _ = dh
    monkeypatch.setattr(_mod(helper)["sp"], "check_output", docker_ps(calls, []))
    assert cli(option, "id") == 1
    assert not [c for c in calls if c[1] in ("exec", "cp")]
    assert [r.getMessage() for r in caplog.records if r.levelname == "ERROR"] == [
        "[-] No running FirmAE container: nothing was run"]


def test_paused_containers_get_no_command(dh):
    helper, calls, _ = dh
    helper.get_container_list()
    helper.get_container_list(with_pause=True)
    assert ["status=running" in c for c in calls] == [True, False]


@pytest.mark.parametrize("args", [
    ("-ec",), ("-ec", "x.bin"), ("-ec", "dlink", "x.bin", "more"), ("-er",), ("-er", "dlink", "x.bin"), ("-c",),
    ("-s", "a", "b"), ("-x",), ("--help",), ()])
def test_wrong_arguments_show_the_usage_and_exit_2(dh, cli, capsys, caplog, args):
    _, calls, root = dh
    (root / "x.bin").write_text("x")
    assert cli(*args) == 2
    assert calls == [] and "-er <firmware>" in capsys.readouterr().out
    assert caplog.messages == (["[-] Wrong option or number of arguments"] if args else [])


@pytest.mark.parametrize("args", [("-ec", "dlink", "typo.bin"), ("-ea", "dlink", "typo.list"), ("-er", "typo.bin"),
                                  ("-ed", "typo.bin"), ("-er", "."), ("-ec", "dlink", "fifo")])
def test_missing_firmware_is_reported_and_exits_2(dh, cli, caplog, args):
    _, calls, root = dh
    os.mkfifo(root / "fifo")
    assert cli(*args) == 2
    assert calls == [] and caplog.messages == ["[-] Can't find firmware file: " + args[-1]]


def test_docker_errors_take_one_line(dh, cli, monkeypatch, caplog):
    helper, calls, root = dh
    sp = _mod(helper)["sp"]
    (root / "x.bin").write_text("x")

    def down(argv, **kw):
        raise subprocess.CalledProcessError(1, argv)
    monkeypatch.setattr(sp, "check_output", down)
    assert cli("-ec", "dlink", "x.bin") == 1
    assert caplog.messages == ["[-] Docker is not available: `docker ps` exited with status 1 (its message is above)"]

    def missing(argv, **kw):
        raise FileNotFoundError(2, "No such file or directory", "docker")
    monkeypatch.setattr(sp, "check_output", missing)
    assert cli("-c", "id") == 1 and "Docker is not available: [Errno 2]" in caplog.messages[-1]


# ---------------------------------------------------------- exit status of a run

@pytest.fixture
def registered(dh, monkeypatch):
    """The firmware is image 5, extracted before. Returns write(result, analysis),
    which puts the results of this run into scratch/5/."""
    helper, _, root = dh
    (root / "x.bin").write_text("x")
    (root / "images").mkdir()
    (root / "images" / "5.tar.gz").write_text("x")
    (root / "scratch" / "5" / "analysis_log").mkdir(parents=True)
    monkeypatch.setattr(_mod(helper)["util"], "get_iid", lambda path, ip: 5)

    def write(result=None, analysis=None):
        for path, text in (("result", result), ("analysis_log/result", analysis)):
            if text is not None:
                (root / "scratch" / "5" / path).write_text(text + "\n")
                os.utime(root / "scratch" / "5" / path, (time.time() + 60,) * 2)
    return write


@pytest.mark.parametrize("flag, result, analysis, status, code", [
    ("-ec", "true", None, 0, 0),
    ("-ec", "false", None, 50, 50),
    ("-ec", None, None, 20, 20),                   # makeImage.sh failed: there is no result
    ("-ec", "true", None, 1, 1),
    ("-ea", "true", "true", 0, 0),
    ("-ea", "true", "partial", 0, 0),              # incomplete is not a failure (README)
    ("-ea", "true", "false", 60, 60),
    ("-ea", "true", None, 60, 60),
    ("-ea", "false", None, 50, 50),
    ("-ec", "false", None, 137, 1),                # run.sh was killed
    ("-ec", "true", None, 143, 143),               # stopped by somebody else
])
def test_exit_status_is_the_pipelines(dh, cli, registered, caplog, flag, result, analysis, status, code):
    helper, _, _ = dh
    helper.container_log, helper.container_status = b"[*] start\n[-] the reason\n", b"%d\n" % status
    registered(result, analysis)
    assert cli(flag, "dlink", "x.bin") == code
    last = [m for m in caplog.messages if ": exit " in m]
    assert len(last) == (code != 0)
    if code:
        assert "exit %d (" % code in last[0] and last[0].endswith("(log: scratch/5/x.bin.log)")
        assert ("killed by signal 9" if status == 137 else "the reason") in last[0]


@pytest.mark.parametrize("late, code", [(200, 0), (400, 1)])
def test_a_successful_run_may_end_long_after_its_result(dh, registered, monkeypatch, caplog, late, code):
    """After the result the pipeline still stops QEMU and releases the image."""
    helper, _, root = dh
    registered("true")
    clock = [0]

    def sleep(seconds):
        clock[0] += seconds
        if clock[0] >= late:
            (root / "scratch" / "docker0_x.status").write_text("0\n")
    monkeypatch.setattr(_mod(helper)["time"], "sleep", sleep)
    assert helper._run_core("-c", "b", str(root / "x.bin"), "docker0_x") == ("docker0_x", code)
    assert ("did not end within 300 s after its result" in caplog.text) == bool(code)


def test_container_that_disappears_without_a_status_is_an_error(dh, cli, registered, monkeypatch, caplog):
    helper, _, _ = dh
    monkeypatch.setattr(_mod(helper)["docker_helper"], "pipeline_running", lambda self, name: False)
    registered("true")
    assert cli("-ec", "dlink", "x.bin") == 1
    assert "exit 1 (INTERNAL): the pipeline left no exit status" in caplog.messages[-1]


@pytest.mark.parametrize("flag", ["-ec", "-ea"])
def test_run_that_could_not_start_leaves_the_active_runs_files(dh, cli, registered, caplog, flag):
    """75: another run holds the image; what is in scratch/5/ is that one's, also a
    result that it writes just now."""
    helper, _, root = dh
    helper.container_status = b"75\n"
    registered("true")
    (root / "scratch" / "5" / "x.bin.log").write_text("active")
    code = cli(flag, "dlink", "x.bin")
    assert sorted(os.listdir(root / "scratch" / "5")) == ["analysis_log", "result", "x.bin.log"]
    assert (root / "scratch" / "5" / "x.bin.log").read_text() == "active"
    assert code == 75 and not [m for m in caplog.messages if "finished" in m]
    assert [n for n in os.listdir(root / "scratch") if n.endswith(".status")] == []


def test_old_logs_of_finished_runs_are_removed_on_request(dh, cli, monkeypatch, tmp_path_factory):
    """FIRMAE_LOCK_PRUNE_DAYS; a log that no scratch/<IID>/ got stays in scratch/ otherwise."""
    helper, calls, root = dh
    scratch = root / "scratch"
    outside = tmp_path_factory.mktemp("host") / "file"
    old, new = time.time() - 8 * 86400, time.time() - 6 * 86400
    gone = ["docker0_x.bin_0a1b2c3d.log", "docker12_x_1_.bin_0a1b2c3d.status", "docker3___0a1b2c3d.log"]
    stay = ["docker0_running_0a1b2c3d.log", "x.bin.log", "docker0_x.bin.log", "docker0_x.bin_0a1b2c3d.log.bak",
            "docker0_x.bin_0A1B2C3D.log", "docker0_x (1).bin_0a1b2c3d.log", "docker0_" + "x" * 61 + "_0a1b2c3d.log",
            "docker_x.bin_0a1b2c3d.log", "docker0_hard_0a1b2c3d.log"]
    for name in gone + stay + ["docker0_recent_0a1b2c3d.log"]:
        (scratch / name).write_text("x")
        os.utime(scratch / name, (old, old))
    os.utime(scratch / "docker0_recent_0a1b2c3d.log", (new, new))
    os.link(scratch / "docker0_hard_0a1b2c3d.log", scratch / "other name")
    outside.write_text("x")
    os.utime(outside, (old, old))
    (scratch / "docker0_link_0a1b2c3d.log").symlink_to(outside)
    os.utime(scratch / "docker0_link_0a1b2c3d.log", (old, old), follow_symlinks=False)
    for name in ("docker0_dir_0a1b2c3d.log", "5.replaced-20261225-120000"):
        (scratch / name).mkdir()
        os.utime(scratch / name, (old, old))
    (root / "x.bin").write_text("x")
    monkeypatch.setattr(_mod(helper)["sp"], "check_output", docker_ps(calls, ["docker0_running_0a1b2c3d"]))
    monkeypatch.setattr(_mod(helper)["docker_helper"], "_run_core", lambda *a: ("n", 0))
    everything = set(os.listdir(scratch))
    for days in (None, "", "0", "9", "x", "-1"):
        if days is not None:
            monkeypatch.setenv("FIRMAE_LOCK_PRUNE_DAYS", days)
        assert cli("-er", "x.bin") == 0
        assert set(os.listdir(scratch)) == everything
    monkeypatch.setenv("FIRMAE_LOCK_PRUNE_DAYS", "7")
    assert cli("-c", "id") == 0                    # not a run
    assert set(os.listdir(scratch)) == everything
    assert cli("-er", "x.bin") == 0
    assert everything - set(os.listdir(scratch)) == set(gone)
    assert outside.exists()


def test_old_logs_stay_when_the_running_containers_are_unknown(dh, monkeypatch):
    helper, _, root = dh
    log = root / "scratch" / "docker0_x.bin_0a1b2c3d.log"
    log.write_text("x")
    os.utime(log, (1000, 1000))
    monkeypatch.setenv("FIRMAE_LOCK_PRUNE_DAYS", "1")

    def down(argv, **kw):
        raise subprocess.CalledProcessError(1, argv)
    with monkeypatch.context() as m:
        m.setattr(_mod(helper)["sp"], "check_output", down)
        helper.prune_logs()
        assert log.exists()
    os.rename(root / "scratch", root / "elsewhere")
    (root / "scratch").symlink_to(root / "elsewhere")
    helper.prune_logs()
    assert (root / "elsewhere" / log.name).exists()
    os.unlink(root / "scratch")
    os.rename(root / "elsewhere", root / "scratch")
    helper.prune_logs()
    assert not log.exists()


@pytest.mark.linux
@pytest.mark.parametrize("name", [b"x (1).bin", b"g\xc3\xbcncel.bin", b"caf\xe9 $(touch PWNED)\\101.bin", b"-n%s\n.bin"])
def test_background_run_leaves_log_and_exit_status(dh, tmp_path, name):
    """The in-container command with a real bash and a fake run.sh. The docker client
    replaces what is not UTF-8, as json does."""
    helper, calls, root = dh
    (root / "run.sh").write_text('#!/bin/sh\nprintf "%s" "$3" > got\necho out; echo err >&2\nexit 50\n')
    (root / "run.sh").chmod(0o755)
    helper._run_core("-c", "d;link", "/fw/" + os.fsdecode(name), "docker0_x")
    argv = next(c for c in calls if c[:3] == ["docker", "exec", "-d"])[4:]
    argv = [os.fsencode(a).decode("utf-8", "replace").replace("/work/FirmAE", str(root)) for a in argv]
    subprocess.run(argv, cwd=tmp_path, check=True, timeout=30)
    assert (root / "got").read_bytes() == b"/work/firmwares/" + name
    assert (root / "scratch" / "docker0_x.log").read_text() == "out\nerr\n"
    assert helper.read_status("docker0_x") == 50
    assert not list(tmp_path.rglob("PWNED"))


@pytest.mark.linux
def test_exit_status_is_left_when_the_group_is_terminated(dh, tmp_path):
    """STOP_PIPELINE signals the whole group, the shell that writes the status included."""
    helper, calls, root = dh
    (root / "run.sh").write_text("#!/bin/bash\ntrap 'sleep 0.3; exit 143' TERM\ntouch ready\nsleep 30 & wait\n")
    (root / "run.sh").chmod(0o755)
    helper._run_core("-c", "dlink", "/fw/x.bin", "docker0_x")
    argv = next(c for c in calls if c[:3] == ["docker", "exec", "-d"])[4:]
    p = subprocess.Popen([a.replace("/work/FirmAE", str(root)) for a in argv], start_new_session=True)
    try:
        deadline = time.monotonic() + 10
        while not (root / "ready").exists() and time.monotonic() < deadline:
            os.sched_yield()
        os.killpg(p.pid, signal.SIGTERM)
        p.wait(10)
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
    assert helper.read_status("docker0_x") == 143


@pytest.mark.parametrize("content", [b"", b"0", b"x\n", b"0\n0\n", b"-1\n", b"1000\n", "\u0663\n".encode()])
def test_anything_but_a_status_is_not_one(dh, content):
    helper, _, root = dh
    (root / "scratch" / "docker0_x.status").write_bytes(content)
    assert helper.read_status("docker0_x") is None


# ---------------------------------------------------------- container and log names, mounts

def test_second_run_of_the_same_firmware_leaves_the_first_one_alone(dh, monkeypatch, tmp_path):
    helper, calls, root = dh
    mod = _mod(helper)
    running, codes = [], []
    for folder in ("a", "b"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "x.bin").write_text(folder)

    def docker(argv, **kw):
        calls.append(argv)
        if argv[:2] == ["docker", "run"]:
            name = argv[argv.index("--name") + 1]
            if name in running:
                raise subprocess.CalledProcessError(125, argv)       # the name is in use
            running.append(name)
        elif argv[:2] == ["docker", "stop"]:
            running.remove(argv[2])
        elif argv[:3] == ["docker", "exec", "-d"]:
            (root / "scratch" / (argv[-1] + ".log")).write_text(argv[-1])
            if len(running) == 1 and not codes:                      # while the first one runs
                first = list(running)
                codes.append(mod["runner"]((0, helper, "-c", "b", str(tmp_path / "b" / "x.bin"))))
                assert running == first
            (root / "scratch" / (argv[-1] + ".status")).write_text("20\n")
        return b""
    monkeypatch.setattr(mod["sp"], "check_output", docker)
    codes.append(mod["runner"]((0, helper, "-c", "b", str(tmp_path / "a" / "x.bin"))))
    assert codes == [20, 20] and running == []
    logs = sorted(n for n in os.listdir(root / "scratch") if n.endswith(".log"))
    assert len(logs) == 2 and all((root / "scratch" / n).read_text() + ".log" == n for n in logs)


@pytest.mark.parametrize("name, shown", [
    ("DIR-868L_fw_revB-2.05.bin", "DIR-868L_fw_revB-2.05.bin"), ("x (1) [a].bin", "x_1_a_.bin"),
    ("g\u00fcncel \u00f6zet.bin", "g_ncel_zet.bin"), (os.fsdecode(b"caf\xe9.bin"), "caf_.bin"),
    ("a:b,c\n$(id).bin", "a_b_c_id_.bin"), ("x" * 251 + ".bin", "x" * 60), ("\u00e7", "_")])
def test_container_name_is_valid_and_recognisable(dh, monkeypatch, tmp_path, name, shown):
    from gui.security import CONTAINER_RE
    helper, calls, _ = dh
    monkeypatch.setattr(helper, "stop_core", lambda n: b"")
    (tmp_path / "fw").mkdir()
    (tmp_path / "fw" / name).write_text("x")
    _mod(helper)["runner"]((12, helper, "-c", "b", str(tmp_path / "fw" / name)))
    run = next(c for c in calls if c[:2] == ["docker", "run"])
    used = run[run.index("--name") + 1]
    assert re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", used) and CONTAINER_RE.fullmatch(used)
    assert re.fullmatch(r"docker12_%s_[0-9a-f]{8}" % re.escape(shown), used)


def test_firmware_directory_reaches_docker_unchanged(dh):
    helper, _, _ = dh
    mod = _mod(helper)

    def mount(source):
        return mod["bind_mount"](source, "/work/firmwares", "ro")
    assert mount("/a b/\u00fc,(x)") == ["-v", "/a b/\u00fc,(x):/work/firmwares:ro"]
    option, value = mount('/a:b/"c",d')
    assert option == "--mount" and next(csv.reader([value])) == [
        "type=bind", 'source=/a:b/"c",d', "target=/work/firmwares", "readonly"]
    assert "readonly" not in mod["bind_mount"]("/a:b", "/x", "rw")[1]
    with pytest.raises(mod["DockerSetupError"], match="UTF-8"):
        mount(os.fsdecode(b"/caf\xe9"))
    argv = helper.run_argv([], "/fw:1", "docker0_x")
    assert argv[argv.index("--mount") + 1] == '"type=bind","source=/fw:1","target=/work/firmwares","readonly"'


def test_firmware_name_of_the_maximum_length_keeps_its_log(dh, registered):
    helper, _, root = dh
    helper.container_status = b"50\n"
    registered("false")
    helper._run_core("-c", "b", "/fw/" + "x" * 255, "docker0_x")
    assert (root / "scratch" / "5" / "docker0_x.log").read_bytes() == helper.container_log


# ---------------------------------------------------------- hostile container: scratch/ is shared

@pytest.fixture
def no_hang():
    def expired(signum, frame):
        pytest.fail("blocked")                     # not an OSError: the helper would catch that
    old = signal.signal(signal.SIGALRM, expired)
    signal.alarm(10)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, old)


def test_planted_links_do_not_redirect_our_files(dh, registered, tmp_path_factory, no_hang):
    helper, _, root = dh
    outside = tmp_path_factory.mktemp("host")
    work = root / "scratch" / "5"
    for name in ("time_elapsed", "fullname", "x.bin.log"):
        (outside / name).write_text("precious")
        (work / name).symlink_to(outside / name)
    helper.container_status = b"50\n"
    registered("false")
    code = helper._run_core("-c", "b", "/fw/x.bin", "docker0_x")[1]
    assert [p.read_text() for p in outside.iterdir()] == ["precious"] * 3
    assert code == 50
    assert (work / "fullname").read_text() == "/fw/x.bin\n" and not (work / "fullname").is_symlink()
    assert re.fullmatch(r"[0-9.]+\n", (work / "time_elapsed").read_text())
    assert (work / "x.bin.log").read_bytes() == helper.container_log
    assert stat.S_IMODE((work / "fullname").stat().st_mode) & 0o022 == 0


def test_a_linked_image_directory_is_not_entered(dh, registered, tmp_path_factory, caplog):
    helper, _, root = dh
    outside = tmp_path_factory.mktemp("host")
    (outside / "result").write_text("true\n")
    (root / "scratch" / "5" / "analysis_log").rmdir()
    (root / "scratch" / "5").rmdir()
    (root / "scratch" / "5").symlink_to(outside)
    helper.container_status = b"20\n"
    code = helper._run_core("-c", "b", "/fw/x.bin", "docker0_x")[1]
    assert os.listdir(outside) == ["result"]
    assert code == 20
    assert not [m for m in caplog.messages if "emulation finished" in m]


@pytest.mark.linux
@pytest.mark.parametrize("plant", ["fifo", "link", "link to a device", "directory", "socket"])
def test_only_regular_files_are_read(dh, tmp_path_factory, no_hang, plant):
    helper, _, root = dh
    outside = tmp_path_factory.mktemp("host") / "result"
    outside.write_text("true\n")
    log = root / "scratch" / "5" / "analysis_log"
    log.mkdir(parents=True)
    paths = [log.parent / "result", log / "steps", root / "scratch" / "docker0_x.log",
             root / "scratch" / "docker0_x.status"]
    for path in paths:
        if plant == "fifo":
            os.mkfifo(path)
        elif plant == "directory":
            path.mkdir()
        elif plant == "socket":
            with socket.socket(socket.AF_UNIX) as s:
                old = os.getcwd()
                os.chdir(path.parent)                                # the length of its address is limited
                try:
                    s.bind(path.name)
                finally:
                    os.chdir(old)
        else:
            path.symlink_to(outside if plant == "link" else "/dev/null")
    helper.pipeline_running = lambda name: False
    assert helper.check_result("docker0_x", 5, True, since=0) is None
    assert helper.failed_steps(5) == "unknown"
    assert helper.read_status("docker0_x") is None
    assert helper.last_error(("docker0_x.log",), 50) == ""


def test_reads_are_bounded(dh, tmp_path, monkeypatch):
    helper, _, root = dh
    read = _mod(helper)["read_regular"]
    with open(tmp_path / "big", "wb") as f:
        f.write(b"head")
        f.truncate(64 << 20)                                         # sparse
        f.seek(0, os.SEEK_END)
        f.write(b"tail")
    assert read(str(tmp_path), "big", limit=4) == b"head"
    assert read(str(tmp_path), "big", limit=4, tail=True) == b"tail"
    (root / "scratch" / "5" / "analysis_log").mkdir(parents=True)
    os.rename(tmp_path / "big", root / "scratch" / "5" / "result")
    assert helper.check_result("docker0_x", 5, True, since=0) is False
    (root / "scratch" / "5" / "analysis_log" / "steps").write_text("nmap 1\n\x1b[2Jrsf 127\n" + "a 1\n" * 100000)
    failed = helper.failed_steps(5)
    assert failed.startswith("nmap (1), ?[2Jrsf (127), a (1)") and len(failed) < 10000


# ---------------------------------------------------------- before a container is stopped

@pytest.mark.parametrize("answers, polls", [
    ([0, 0, 0, 1], 3), ([0] * 6, 5), ([0, None, 1], 2),              # gone; never ends; one failed call
    ([1], 0), ([None], 0)])                                          # no pipeline; no such container
def test_wind_down(monkeypatch, answers, polls):
    monkeypatch.setattr(firmae.time, "sleep", lambda s: None)
    calls = []

    def in_container(argv, timeout):
        assert timeout > 0
        calls.append(argv)
        return (answers + [0])[len(calls) - 1]
    firmae.wind_down(in_container, grace=5)
    assert calls == ([["bash", "-c", firmae.STOP_PIPELINE]] + [list(firmae.FIND_PIPELINE)] * polls
                     + [["bash", "-c", firmae.RELEASE_LOOPS]])


def test_wind_down_is_bounded_when_docker_stops_answering(monkeypatch):
    """Every call takes all of its time: that was 20 times a minute."""
    clock = [0]
    monkeypatch.setattr(firmae.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr(firmae.time, "monotonic", lambda: clock[0])
    first = [0]

    def in_container(argv, timeout):
        if first:
            return first.pop()
        clock[0] += timeout
    firmae.wind_down(in_container, grace=20)
    assert clock[0] <= 20 + 20 + 60


@pytest.mark.parametrize("error, text", [
    (subprocess.TimeoutExpired(["docker", "stop", "NAME"], 60), "`docker stop` did not end within 60 s"),
    (subprocess.CalledProcessError(1, ["docker", "stop", "NAME"]),
     "`docker stop` exited with status 1 (its message is above)")])
@pytest.mark.parametrize("stopped_by", [None, KeyboardInterrupt])
def test_docker_that_does_not_stop_the_container_does_not_hold_us(dh, monkeypatch, tmp_path, caplog,
                                                                 error, text, stopped_by):
    helper, calls, _ = dh
    mod = _mod(helper)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    real = mod["sp"].check_output

    def docker(argv, **kw):
        if argv[:2] == ["docker", "stop"]:
            calls.append(argv)
            assert 10 < kw["timeout"] <= 60        # docker itself waits 10 s
            raise error
        if stopped_by and argv[:3] == ["docker", "exec", "-d"]:
            raise stopped_by
        return real(argv, **kw)
    monkeypatch.setattr(mod["sp"], "check_output", docker)
    helper.container_status = b"50\n"
    if stopped_by:
        with pytest.raises(stopped_by):
            mod["runner"]((0, helper, "-c", "b", str(fw)))
    else:
        assert mod["runner"]((0, helper, "-c", "b", str(fw))) == 50
    name = calls[-1][2]
    assert calls[-1][:2] == ["docker", "stop"] and caplog.messages[-1] == (
        "[-] %s: could not stop this container, it may still be running: %s" % (name, text))
