"""The pipeline when it is interrupted, when a step fails in a way nobody planned
for, and with file names and texts that are not ours."""

import fcntl
import io
import os
import signal
import subprocess
import time
from unittest.mock import Mock

import pytest

from firmae import config, extractuser, log, pipeline, __main__ as cli
from firmae.errors import ExitCode
from firmae.log import Reporter
from firmae.pipeline import Pipeline
from scripts import makeNetwork as mn
from scripts.procgroup import raise_on_sigterm

from test_locking import firmware_lock
from test_pipeline import IID, as_user, built, fw, proc_gone, project, run  # noqa: F401  (fixtures)

pytestmark = pytest.mark.linux

HOSTILE = b"fw\xff\x1b[31m\n\xe2\x80\xae.bin"         # not UTF-8, ESC, newline, right-to-left override


def wait_for(path, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.exists() and path.read_text():
            return path.read_text()
        time.sleep(0.02)
    pytest.fail("%s did not appear" % path)


def in_child(work):
    """work() in a process of its own that turns signals into exceptions, as run.sh does."""
    pid = os.fork()
    if pid == 0:
        code = 99
        try:
            os.setpgid(0, 0)
            raise_on_sigterm()
            work()
        except SystemExit as e:
            code = e.code
        except KeyboardInterrupt:
            code = 130
        finally:
            os._exit(code)
    return pid


# ---------------------------------------------------------------- nobody reads the output any more

GONE = """if 1:
    import sys
    sys.path[:0] = [sys.argv[1], sys.argv[1] + "/tests/unit"]
    from firmae import config
    from firmae.log import Reporter
    from firmae.pipeline import Pipeline
    from scripts.procgroup import raise_on_sigterm
    raise_on_sigterm("stopping")
    say = Reporter()
    try:
        code = Pipeline(config.load(sys.argv[2]), "check", "dlink", say).run_firmware(sys.argv[3])
    except SystemExit as e:
        say.error("terminated")
        code = e.code
    sys.exit(int(code))
"""


@pytest.mark.parametrize("ends", ["well", "badly", "signal"])
@pytest.mark.parametrize("merged", [True, False])
def test_the_run_and_its_cleanup_go_on_when_the_reader_is_gone(repo_root, project, ends, merged):
    """A closed terminal, panel or `| head`: the first line after that ended the
    run, and the first one in the cleanup left mounts and loop devices behind."""
    with open(project / "firmae.config", "a") as f:
        f.write("release_emulation () {\n    for i in 1 2 3; do echo message $i; echo message $i >&2; done\n"
                "    /bin/echo message >&2\n    echo done >> \"$PROJECT/released\"\n}\n")
    script = project / "scripts/makeImage.sh"
    script.write_text('#!/bin/bash\ntouch "$PROJECT/image_started"\n'
                      'until [ -e "$PROJECT/reader_gone" ]; do sleep 0.02; done\n'
                      + {"well": "", "badly": "echo boom; exit 1\n", "signal": "kill -TERM $PPID; sleep 20\n"}[ends])
    errors = project / "errors"
    with open(errors, "wb") as err:
        p = subprocess.Popen(["python3", "-c", GONE, str(repo_root), str(project), fw(project)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT if merged else err)
    try:
        for _ in range(500):
            if (project / "image_started").exists() or p.poll() is not None:
                break
            time.sleep(0.02)
        p.stdout.close()
        (project / "reader_gone").write_text("")
        assert p.wait(timeout=30) == {"well": 0, "badly": 30, "signal": 143}[ends]
    finally:
        p.kill()
        p.wait()
    assert (project / "released").read_text() == "done\n" * 2          # at the start and at the end
    said = errors.read_text()
    assert "Traceback" not in said and "Exception ignored" not in said and "Broken pipe" not in said
    text = (project / "scratch" / IID / "firmae.log").read_text()
    assert {"well": "Web service on", "badly": "makeImage.sh failed", "signal": "image"}[ends] in text


@pytest.mark.parametrize("error", [OSError(32, "EPIPE"), OSError(5, "EIO"), ValueError("I/O operation on closed file")])
def test_an_error_of_the_console_is_not_ours(tmp_path, error):
    class Gone:
        lines = 0

        def write(self, text):
            self.lines += 1
            raise error

        def isatty(self):
            return False
    say = Reporter(out=Gone())
    say.bind("7", tmp_path / "log")
    say.info("one")
    say.plain("two")
    say.error("three")
    assert say.out.lines == 3 and (tmp_path / "log").read_text().count("\n") == 2


FULL = """if 1:
    import os, sys, time
    sys.path.insert(0, sys.argv[1])
    from firmae.log import Reporter
    say = Reporter(color=False)
    for i in range(3000):
        say.info("x" * 60)
    open(sys.argv[2], "w").close()
    while len(sys.argv) > 3 and not os.path.exists(sys.argv[3]):
        time.sleep(0.02)
    say.error("RESULT")
    sys.exit(7)
"""


def test_a_console_that_is_full_for_a_moment(repo_root, tmp_path):
    """One EAGAIN or ENOSPC was the end of the output for the rest of the run."""
    ours, theirs = os.pipe()
    os.set_blocking(theirs, False)
    p = subprocess.Popen(["python3", "-c", FULL, str(repo_root), str(tmp_path / "full"), str(tmp_path / "go")],
                         stdout=theirs, stderr=subprocess.PIPE)
    os.close(theirs)
    with open(ours, "rb") as pipe:
        for _ in range(500):
            if (tmp_path / "full").exists():
                break
            time.sleep(0.02)
        said = os.read(ours, 1 << 20)
        (tmp_path / "go").write_text("")
        said += pipe.read()
    assert p.communicate(timeout=20)[1] == b"" and p.returncode == 7
    assert said.endswith(b"[-] RESULT\n") and len(said) < 3000 * 60


def test_a_console_that_stays_full(repo_root, tmp_path):
    with open("/dev/full", "wb") as full:
        p = subprocess.run(["python3", "-c", FULL, str(repo_root), str(tmp_path / "full")],
                           stdout=full, stderr=subprocess.PIPE, timeout=20)
    assert p.returncode == 7 and p.stderr == b""        # not 120, no "Exception ignored"


# ---------------------------------------------------------------- signals

@pytest.mark.parametrize("first, second, code", [(signal.SIGTERM, signal.SIGTERM, 143),
                                                 (signal.SIGINT, signal.SIGINT, 130),
                                                 (signal.SIGTERM, signal.SIGHUP, 143)])
def test_a_second_signal_does_not_free_the_locks_early(project, monkeypatch, first, second, code):
    """The second one ended stop_group(): the stage was never killed, and the
    locks were free while it still wrote to the image."""
    monkeypatch.setattr(pipeline, "STAGE_GRACE", 1)
    (project / "scripts/makeImage.sh").write_text(
        '#!/bin/bash\ntrap "" TERM INT HUP\necho $$ > "$PROJECT/stage"\nwhile :; do /bin/sleep 0.05; done\n')
    firmware = fw(project)
    pid = in_child(lambda: run(project, firmware=firmware))
    stage = int(wait_for(project / "stage"))
    try:
        os.kill(pid, first)
        time.sleep(0.3)
        os.kill(pid, second)
        with open(firmware_lock(project, firmware)) as f:      # until the kernel gives it to us
            fcntl.flock(f, fcntl.LOCK_EX)
            assert proc_gone(stage)
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == code
    finally:
        if not proc_gone(stage):
            os.kill(stage, signal.SIGKILL)


def test_a_signal_during_the_final_release_waits_for_it(project, monkeypatch):
    calls = project / "release"
    with open(project / "firmae.config", "a") as f:
        f.write('release_emulation () {\n  echo start >> "$PROJECT/release"\n'
                '  if [ "$(wc -l < "$PROJECT/release")" -ge 3 ]; then kill -TERM "$RUNNER"; /bin/sleep 0.4; fi\n'
                '  echo end >> "$PROJECT/release"\n}\n')

    def work():
        os.environ["RUNNER"] = str(os.getpid())
        run(project)
    pid = in_child(work)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 143
    time.sleep(0.5)
    assert calls.read_text().split() == ["start", "end"] * 2         # before the build, and at the end


def test_ctrl_c_at_the_terminal_does_not_reach_the_release(project):
    with open(project / "firmae.config", "a") as f:
        f.write('release_emulation () { ps -o pgid= -p $$ >> "$PROJECT/pgid"; }\n')
    assert run(project)[0] == ExitCode.OK
    groups = (project / "pgid").read_text().split()
    assert len(groups) == 2 and str(os.getpgrp()) not in groups


def test_an_error_while_stopping_does_not_hide_the_signal(project, as_user, monkeypatch):
    """Ctrl-C and then a failed cleanup: a directory run went on with the next firmware."""
    def interrupted(argv, timeout, **kw):
        as_user.behaviour["survivors"] = [4242]          # makes the cleanup raise a FirmAEError
        raise KeyboardInterrupt
    monkeypatch.setattr(pipeline, "run_with_timeout", interrupted)
    out = io.StringIO()
    with pytest.raises(KeyboardInterrupt):
        Pipeline(config.load(str(project)), "check", "dlink", Reporter(out=out, color=False)).run_firmware(fw(project))
    assert "survive SIGKILL" in out.getvalue()


# ---------------------------------------------------------------- unexpected errors, hostile names

def as_root(monkeypatch, project):
    """Only the command line's privilege check; the stage stubs run as this user."""
    monkeypatch.chdir(project)
    monkeypatch.setattr(cli, "os", Mock(wraps=os, geteuid=lambda: 0))
    monkeypatch.setattr(cli.qemu, "check_guest_account", lambda: None)


def test_an_unexpected_error_costs_one_firmware(project, tmp_path, monkeypatch, capsys):
    d = tmp_path / "fw"
    d.mkdir()
    for name in ("a.bin", "b.bin", "c.bin"):
        (d / name).write_text("x")
    as_root(monkeypatch, project)
    real = Pipeline._extract

    def extract(self, flag, infile, brand_args):
        if infile.endswith("a.bin"):
            raise RuntimeError("boom\x1b[2J")
        real(self, flag, infile, brand_args)
    monkeypatch.setattr(Pipeline, "_extract", extract)
    monkeypatch.setattr(pipeline.State, "write_time", lambda self, name, seconds: 1 / 0 if name == "arch" else None)
    assert cli.main(["-c", "dlink", str(d)]) == ExitCode.INTERNAL
    out = capsys.readouterr().out
    assert out.count("emulation start!!!") == 3 and out.count("unexpected error: ") == 3
    # no log file yet for the first one: its traceback is on the console
    assert "unexpected error: RuntimeError: boom?[2J" in out and "\nTraceback (most recent call last):\n" in out
    assert "ZeroDivisionError: division by zero" in out and out.count("Traceback") == 1 and "\x1b" not in out
    text = (project / "scratch" / IID / "firmae.log").read_text()
    assert text.count("Traceback (most recent call last):") == 2 and "1 / 0" in text
    for name in ("a.bin", "b.bin", "c.bin"):             # and nothing stays locked
        with open(firmware_lock(project, str(d / name))) as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)


@pytest.mark.parametrize("worker", [False, True])
def test_a_hostile_file_name_works_like_any_other(project, request, worker):
    user = request.getfixturevalue("as_user") if worker else None
    path = os.path.join(os.fsencode(os.path.dirname(fw(project))), HOSTILE)
    with open(path, "wb") as f:
        f.write(b"x")
    raw = io.BytesIO()
    out = io.TextIOWrapper(raw, encoding="utf-8")           # strict, as a terminal
    pipe = Pipeline(config.load(str(project)), "check", "dlink", Reporter(out=out, color=False))
    assert pipe.run_firmware(os.fsdecode(path)) == ExitCode.OK
    shown = "fw\\xff?[31m ?"
    text = raw.getvalue().decode()
    assert "/x/%s.bin emulation start!!!\n" % shown in text and "\x1b" not in text
    work = project / "scratch" / IID
    assert (work / "name").read_text() == shown + "\n"
    text = (work / "firmae.log").read_text()
    assert shown in text and "\x1b" not in text and all(" [iid=" in line for line in text.splitlines())
    if worker:
        assert os.fsencode(user.register.call_args_list[0].args[0]) == path
        assert [os.path.basename(c["inner"][-2]) for c in user.calls] == ["fw__[31m__.bin"] * 2


def test_one_line():
    assert log.one_line("a\tb\r\nc\x1b[2J \u202e\udcff\u00e7 \ud800") == "a b c?[2J ?\\xff\u00e7 ?"
    assert log.one_line("") == ""


def test_the_console_need_not_be_utf8():
    raw = io.BytesIO()
    r = Reporter(out=io.TextIOWrapper(raw, encoding="ascii"), color=False)
    r.info("g\u00fcncel")
    r.plain("\u0131\udcff")
    assert raw.getvalue() == b"[*] g\\xfcncel\n\\u0131\\udcff\n"


def test_a_full_disk_does_not_end_the_run_in_the_log():
    r = Reporter(out=io.StringIO(), color=False)
    r.bind("1", "/dev/full")
    r.info("x")
    r.close()
    assert r.out.getvalue() == "[*] x\n"


def test_the_tail_of_a_stage_log_is_printable(project):
    (project / "scripts/makeImage.sh").write_text('#!/bin/bash\nprintf "a\\tb \\033]0;PWNED\\007\\033[2J\\n"\nexit 1\n')
    code, out, _ = run(project)
    assert code == ExitCode.IMAGE and "a b ?]0;PWNED??[2J\n" in out and "\x1b" not in out


# ---------------------------------------------------------------- what earlier runs left

def test_the_mode_links_are_made_for_an_image_that_is_there(project):
    """The run that built it ended right after makeNetwork.py had written web=true."""
    work = project / "scratch" / IID
    built(work)
    (work / "run_debug.sh").unlink()
    code, out, _ = run(project)
    assert code == ExitCode.OK and "already succeed emulation!!!" in out and not (project / "image_done").exists()
    assert {os.readlink(work / ("run_%s.sh" % m)) for m in ("debug", "analyze", "boot")} == {"./run.sh"}


def test_a_rebuild_without_a_network_shows_none_of_the_old_one(project):
    """A current run.sh and emulation.conf, but no web service: the image is built again."""
    (project / "scripts/makeNetwork.py").write_text("")
    work = project / "scratch" / IID
    built(work)
    (work / "web").write_text("false\n")
    for name in ("ip_num", "isDhcp", "hostfwd"):
        (work / name).write_text("true\n")
    code, out, _ = run(project)
    assert code == ExitCode.UNREACHABLE and (project / "image_done").exists()
    assert "Network reachable" not in out and "192.168.0.1" not in out
    left = set(os.listdir(work)) & {"web", "ping", "ip", "ip_num", "isDhcp", "hostfwd", "run.sh", mn.EMULATION_FILE}
    assert left == set() and (work / "result").read_text() == "false\n"


# ---------------------------------------------------------------- exit codes, limits, entry point

def test_an_unusable_workspace_is_not_busy(project, as_user):
    as_user.base.mkdir()
    as_user.base.chmod(0o777)
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION and "group/other writable" in out
    assert as_user.calls == []


@pytest.mark.parametrize("value", ["0", "255", "65537", "1e3", "-1", "\u0662\u0660\u0664\u0668"])
def test_an_invalid_memory_limit_is_refused(project, as_user, monkeypatch, value):
    monkeypatch.setenv("FIRMAE_EXTRACT_MEM_MIB", value)
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION and "FIRMAE_EXTRACT_MEM_MIB must be between 256 and 65536 MiB" in out
    assert as_user.calls == []


def test_the_memory_limit_reaches_the_worker_and_is_reported(project, as_user, monkeypatch):
    monkeypatch.setenv("FIRMAE_EXTRACT_MEM_MIB", "300")
    assert run(project)[0] == ExitCode.OK
    for call in as_user.calls:
        assert call["inner"][call["inner"].index("--memory-mib") + 1] == "300"
    assert "FIRMAE_EXTRACT_MEM_MIB" not in as_user.calls[0]["env"]
    as_user.behaviour["rc"] = extractuser.EXIT_MEMORY
    code, out, _ = run(project, firmware=fw(project, "bomb.bin"))
    assert code == ExitCode.EXTRACTION
    assert "[-] extractor.py (-nk) reached the memory limit of 300 MiB per process" in out
    assert "FIRMAE_EXTRACT_MEM_MIB raises it" in out


def test_an_image_is_built_without_a_kernel_that_needs_too_much_memory(project, as_user, monkeypatch):
    spy = pipeline.run_with_timeout

    def worker(argv, timeout, **kw):
        return (extractuser.EXIT_MEMORY, False) if "-nf" in argv else spy(argv, timeout, **kw)
    monkeypatch.setattr(pipeline, "run_with_timeout", worker)
    code, out, _ = run(project)
    assert code == ExitCode.OK and (project / "image_done").exists()
    assert "[*] extractor.py (-nf) reached the memory limit" in out
    assert not (project / "images" / (IID + ".kernel")).exists()


def test_a_directory_without_firmware_is_an_error(project, tmp_path, monkeypatch, capsys):
    (tmp_path / "empty" / "sub").mkdir(parents=True)
    as_root(monkeypatch, project)
    assert cli.main(["-c", "dlink", str(tmp_path / "empty")]) == ExitCode.USAGE
    assert "[-] no firmware file in %s\n" % (tmp_path / "empty") in capsys.readouterr().out


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every directory")
def test_an_unreadable_directory_is_reported(project, tmp_path, monkeypatch, capsys):
    d = tmp_path / "fw"
    (d / "closed").mkdir(parents=True)
    (d / "a.bin").write_text("a")
    (d / "closed").chmod(0)
    as_root(monkeypatch, project)
    try:
        assert cli.main(["-c", "dlink", str(d)]) == ExitCode.EXTRACTION
    finally:
        (d / "closed").chmod(0o755)
    out = capsys.readouterr().out
    assert "cannot read directory %s/closed: Permission denied" % d in out and "a.bin emulation start" in out


@pytest.mark.parametrize("candidates, setting, limit, said", [
    (20, None, 900 + 20 * 1020, False),
    (5000, None, pipeline.__dict__.get("NETWORK_MAX_TIMEOUT"), True),      # was: 59 days
    (5000, "100000", 100000, False)])
def test_the_number_of_init_candidates_does_not_decide_the_time_limit(project, monkeypatch, candidates, setting,
                                                                    limit, said):
    monkeypatch.delenv("FIRMAE_TIMEOUT_NETWORK", raising=False)
    if setting:
        monkeypatch.setenv("FIRMAE_TIMEOUT_NETWORK", setting)
    seen = {}
    real = pipeline.run_with_timeout

    def spy(argv, timeout, **kw):
        seen[argv[2] if argv[0] == "python3" else argv[0]] = timeout
        return real(argv, timeout, **kw)
    monkeypatch.setattr(pipeline, "run_with_timeout", spy)
    (project / "scripts/makeImage.sh").write_text(
        '#!/bin/bash\nfor ((i = 0; i < %d; i++)); do echo "/$i/rcS"; done > scratch/$1/init\n' % candidates)
    code, out, _ = run(project)
    assert code == ExitCode.OK and seen["./scripts/makeNetwork.py"] == limit <= 100000
    assert ("%d init candidates: not all may be tried" % candidates in out) == said


def test_one_init_candidate_always_gets_its_full_time(project, monkeypatch):
    monkeypatch.delenv("FIRMAE_TIMEOUT_NETWORK", raising=False)
    monkeypatch.setenv("TIMEOUT", "1")
    pipe = Pipeline(config.load(str(project)), "check", "dlink", Reporter(out=io.StringIO(), color=False))
    pipe.cfg = Mock(TIMEOUT=30000, CHECK_TIMEOUT=360)
    pipe.state = Mock(path=lambda name: str(project / name))
    (project / "init").write_text("/sbin/init\n" * 9)
    assert pipe._network_timeout() == 900 + 30000 + 360 + 300


def test_run_sh_does_not_import_from_the_working_directory(repo_root, tmp_path):
    """Started as root in a directory with downloaded files."""
    for name in ("json", "argparse", "psycopg2", "scripts"):
        (tmp_path / (name + ".py")).write_text("open(%r, 'w').close()\n" % str(tmp_path / "planted"))
    res = subprocess.run(["bash", str(repo_root / "run.sh")], cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert res.returncode == ExitCode.USAGE, res.stderr
    assert "Usage: %s/run.sh [mode]" % repo_root in res.stdout
    assert not (tmp_path / "planted").exists()
