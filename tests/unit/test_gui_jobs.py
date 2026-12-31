"""Jobs of the web panel: settings, live log, stopping, odd file names (gui/runner.py)."""

import http.client
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

import pytest

from gui import config_io, docker_mgr, inspector, runner, server
from gui.runner import Job, JobManager, launch_command
from test_gui import (_http_json, fake_workspace, gui_server, on_windows, session_cookie,  # noqa: F401  (fixtures)
                      without_login)

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
SECRET = "p w'$(x)\u00fc"
TOKEN = {"X-FirmAE-Token": "testtoken123"}


def spawn(jobs, *cmd, **more):
    summary = jobs._spawn_job(**dict(dict(kind="emulation", label="x", mode="check", runner="local", brand="auto",
                                          firmware_rel="x.bin", cmd=list(cmd), env_overrides={}), **more))
    return jobs.get_job(summary["id"])


def spawn_python(jobs, code, *args, **more):
    return spawn(jobs, sys.executable, "-c", code, *args, **more)


def texts(job, stream=None):
    return [line["text"] for line in job.get_logs() if stream in (None, line["stream"])]


def finished_job(lines=()):
    job = Job("a" * 12, "emulation", "x", "check", "local", "auto", "x.bin", ["x"], {})
    for line in lines:
        job.append_line(line)
    return job


# ------------------------------------------------------------------ settings of the panel

@pytest.fixture
def panel_settings(monkeypatch):
    for name in [n for n in os.environ if n.startswith("FIRMAE_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("FIRMAE_DB_PASSWORD", SECRET)
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "2")
    monkeypatch.setenv("FIRMAE_DB_PORT", "5433")
    monkeypatch.setenv("FIRMAE_DIR", "/elsewhere")          # firmae.config's own, not a setting


def test_settings_cross_wsl_by_name(fake_workspace, on_windows, panel_settings, monkeypatch):
    monkeypatch.setenv("WSLENV", "WT_SESSION:FIRMAE_DB_PASSWORD/p:")
    jobs = JobManager(str(fake_workspace))
    cmd, overrides, _ = on_windows(jobs.build_emulation_command, {
        "runner": "local", "mode": "check", "firmware": "dlink/DIR-868L.zip", "db_port": "6000"})
    argv, env, names = launch_command(cmd, overrides)
    assert names == ["FIRMAE_DB_PASSWORD", "FIRMAE_MAX_PARALLEL"]        # the form's port wins
    assert env["WSLENV"] == "WT_SESSION:FIRMAE_DB_PASSWORD/u:FIRMAE_MAX_PARALLEL/u"
    assert env["FIRMAE_DB_PASSWORD"] == SECRET and SECRET not in " ".join(argv)
    # in front of the program only a constant script, which starts it unchanged
    program = cmd[cmd.index("--exec") + 1:]
    assert argv == cmd[:cmd.index("--exec") + 1] + ["sh", "-c", 'echo "$$"; exec "$@"', "sh"] + program


def test_windows_path_in_the_panels_hwmock_setting_is_converted(monkeypatch):
    for value, expected in (("C:\\FirmAE\\t.conf", True), ("/mnt/c/t.conf", False), ("examples/t.conf", False)):
        monkeypatch.setenv("FIRMAE_HWMOCK_CONF", value)
        monkeypatch.setattr(runner, "windows_to_wsl_path", lambda path: "/converted")
        env = launch_command(["wsl", "--cd", "/", "--exec", "true"], {})[1]
        assert env["FIRMAE_HWMOCK_CONF"] == ("/converted" if expected else value)


@pytest.mark.parametrize("runner_name", ["local", "docker"])
def test_hwmock_table_gets_a_wsl_path(fake_workspace, on_windows, runner_name):
    payload = {"runner": runner_name, "mode": "check", "firmware": "dlink/DIR-868L.zip", "hwmock": True,
               "hwmock_conf": "examples/custom.hwmock"}
    jobs = JobManager(str(fake_workspace))
    table = os.path.realpath(fake_workspace / "examples" / "custom.hwmock")
    calls = []
    original = runner.windows_to_wsl_path
    runner_env = on_windows(lambda: (setattr(runner, "windows_to_wsl_path", lambda p: calls.append(p) or original(p)),
                                     jobs.build_emulation_command(payload))[1])[1]
    runner.windows_to_wsl_path = original
    assert runner_env["FIRMAE_HWMOCK_CONF"] == original(table) and table in calls


def test_a_strange_distribution_is_refused(fake_workspace, on_windows):
    jobs = JobManager(str(fake_workspace))
    for name in ("--exec", "-u", "a b", "$(id)"):
        with pytest.raises(ValueError, match="WSL distribution"):
            on_windows(jobs.build_emulation_command, {
                "runner": "docker", "mode": "check", "firmware": "dlink/DIR-868L.zip", "wsl_distro": name})


@pytest.fixture
def fake_sudo(tmp_path, monkeypatch):
    """`sudo -n` that does what this user may do anyway, or refuses (file "refuse")."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "sudo").write_text("""#!%s
import os, sys
here = %r
args = sys.argv[1:]
with open(here + "/log", "a") as f:
    f.write(repr(args) + "\\n")
assert args.pop(0) == "-n"
if args[0] == "kill" and os.path.exists(here + "/refuse"):
    sys.exit("sudo: a password is required")
keep, env = [], {"PATH": os.environ["PATH"]}
while args[0].startswith("--preserve-env=") or "=" in args[0].partition("/")[0]:
    name, _, value = args.pop(0).partition("=")
    if name == "--preserve-env":
        if os.path.exists(here + "/refuse-env"):
            sys.exit("sudo: sorry, you are not allowed to set the following environment variables: " + value)
        env.update((n, os.environ[n]) for n in value.split(",") if n in os.environ)
    else:
        env[name] = value
os.execvpe(args[0], args, env)
""" % (sys.executable, str(bin_dir)))
    (bin_dir / "sudo").chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (bin_dir, os.environ["PATH"]))
    return bin_dir


@posix_only
def test_settings_cross_sudo_by_name(fake_workspace, panel_settings, fake_sudo):
    jobs = JobManager(str(fake_workspace))
    code = "import json, os; print(json.dumps({k: v for k, v in os.environ.items() if k.startswith('FIRMAE_')}))"
    job = spawn(jobs, "sudo", "-n", "FIRMAE_DB_PORT=6000", sys.executable, "-c", code,
                env_overrides={"FIRMAE_DB_PORT": "6000"})
    assert job.wait_finished(10)
    assert json.loads(texts(job, "stdout")[0]) == {
        "FIRMAE_DB_PASSWORD": SECRET, "FIRMAE_MAX_PARALLEL": "2", "FIRMAE_DB_PORT": "6000"}
    log = (fake_sudo / "log").read_text(encoding="utf-8")
    assert "--preserve-env=FIRMAE_DB_PASSWORD,FIRMAE_MAX_PARALLEL" in log and "p w" not in log
    shown = " ".join(texts(job, "system"))
    assert "FIRMAE_DB_PASSWORD, FIRMAE_MAX_PARALLEL" in shown and SECRET not in shown

    (fake_sudo / "refuse-env").touch()                       # sudoers without SETENV
    job = spawn(jobs, "sudo", "-n", sys.executable, "-c", code)
    assert job.wait_finished(10) and job.status == "failed"
    assert "not allowed to set" in texts(job, "stdout")[0]


# ------------------------------------------------------------------ stopping

SLEEPER = """
import signal, sys, time
def stop(*_):
    signal.signal(signal.SIGTERM, signal.SIG_DFL)            # a second signal would end the cleanup
    print("cleaning", flush=True); time.sleep(0.4); print("cleaned", flush=True); raise SystemExit(143)
signal.signal(signal.SIGTERM, stop)
print("ready", flush=True); time.sleep(20)
"""


def wait_for(condition, seconds=10):
    deadline = time.monotonic() + seconds
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert condition()


@posix_only
@pytest.mark.parametrize("sudo", [False, True])
def test_second_stop_does_not_cut_off_the_cleanup(fake_workspace, fake_sudo, monkeypatch, sudo):
    jobs = JobManager(str(fake_workspace))
    if sudo:            # the job is root's: only `sudo -n kill` reaches it
        monkeypatch.setattr(runner.os, "killpg", lambda *_: (_ for _ in ()).throw(PermissionError(1, "EPERM")))
    job = spawn(jobs, *(["sudo", "-n"] if sudo else []), sys.executable, "-c", SLEEPER)
    wait_for(lambda: "ready" in texts(job))
    assert jobs.stop_job(job.id) == (True, "Termination signal sent")
    assert job.summary()["stopping"] is True
    wait_for(lambda: "cleaning" in texts(job))
    assert jobs.stop_job(job.id) == (True, "The job is already stopping")
    assert job.wait_finished(10)
    assert "cleaned" in texts(job) and (job.status, job.exit_code) == ("stopped", 143)
    kills = [line for line in (fake_sudo / "log").read_text().splitlines() if "kill" in line] if sudo else []
    assert kills == (["['-n', 'kill', '-TERM', '--', '-%d']" % job.process.pid] if sudo else [])


@posix_only
def test_a_stop_that_sudo_refuses_is_reported(fake_workspace, fake_sudo, monkeypatch, gui_server):
    base, srv = gui_server
    job = spawn(srv.jobs, "sudo", "-n", sys.executable, "-c", SLEEPER)
    wait_for(lambda: "ready" in texts(job))
    (fake_sudo / "refuse").touch()
    status, answer = _http_json("%s/api/jobs/%s/stop" % (base, job.id), "POST", {}, TOKEN)
    assert status == 400
    for text in (answer["error"], " ".join(texts(job, "system"))):
        assert "still running" in text and "a password is required" in text and "-%d" % job.process.pid in text
    assert (job.status, job.stopping) == ("running", False)
    (fake_sudo / "refuse").unlink()
    assert jobs_stop(srv, job) and job.status == "stopped"


def jobs_stop(srv, job):
    return srv.jobs.stop_job(job.id)[0] and job.wait_finished(10)


@posix_only
def test_sigkill_after_the_grace(fake_workspace, monkeypatch):
    monkeypatch.setattr(runner, "STOP_GRACE", 0.2)
    jobs = JobManager(str(fake_workspace))
    job = spawn_python(jobs, "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                             "print('ready', flush=True); time.sleep(20)")
    wait_for(lambda: "ready" in texts(job))
    assert jobs.stop_job(job.id)[0] and job.wait_finished(10)
    assert (job.status, job.exit_code) == ("stopped", -signal.SIGKILL)
    assert any("SIGKILL" in line for line in texts(job, "system"))


def test_a_job_ends_although_a_child_holds_its_output(fake_workspace, monkeypatch):
    monkeypatch.setattr(runner, "OUTPUT_LINGER", 0.2, raising=False)
    jobs = JobManager(str(fake_workspace))
    job = spawn_python(jobs, "import subprocess, sys; print('mine', flush=True); subprocess.Popen("
                             "[sys.executable, '-c', 'import time; time.sleep(2); print(\"late\", flush=True)'])")
    assert job.wait_finished(1.8) and (job.status, job.exit_code) == ("succeeded", 0)
    count = len(texts(job))
    assert "mine" in texts(job) and any("still running" in line for line in texts(job, "system"))
    time.sleep(1)
    assert len(texts(job)) == count


def test_a_closing_panel_starts_nothing(fake_workspace):
    jobs = JobManager(str(fake_workspace))
    job = spawn_python(jobs, "pass")
    assert job.wait_finished(10)
    assert jobs.shutdown_all(1) == 0
    with pytest.raises(ValueError, match="shutting down"):
        spawn_python(jobs, "pass")


def test_a_job_that_starts_while_the_panel_closes_is_stopped_too(fake_workspace, monkeypatch):
    jobs = JobManager(str(fake_workspace))
    starting, go_on, results = threading.Event(), threading.Event(), []
    original = subprocess.Popen

    def slow(*args, **kw):
        starting.set()
        go_on.wait(10)
        return original(*args, **kw)
    monkeypatch.setattr(runner.subprocess, "Popen", slow)
    starter = threading.Thread(target=lambda: results.append(spawn_python(jobs, "import time; time.sleep(20)")))
    starter.start()
    assert starting.wait(10)
    closer = threading.Thread(target=lambda: results.append(jobs.shutdown_all(10)))
    closer.start()
    closer.join(0.3)
    go_on.set()
    starter.join(10)
    closer.join(15)
    job, left = sorted(results, key=lambda r: isinstance(r, int))
    try:
        assert left == 0 and job.status == "stopped"
    finally:
        if job.process.poll() is None:
            job.process.kill()


def test_a_docker_build_needs_an_object(gui_server):
    base, srv = gui_server
    for body in ([1], "x", 5):
        status, answer = _http_json(base + "/api/docker/build", "POST", body, TOKEN)
        assert status == 400 and "Invalid request body" in answer["error"]
    assert srv.jobs.list_jobs() == []


class WslJob:
    """What runner needs of a job that runs through wsl.exe."""
    def __init__(self, jobs, monkeypatch, first_line="4711"):
        self.killed, self.ended = [], []
        self.job = job = Job("w" * 12, "emulation", "x", "run", "local", "auto", "x.bin",
                             ["wsl", "-d", "Ubuntu", "-u", "root", "--cd", "/r", "--exec", "env", "./run.sh"], {})
        outer = self

        class Proc:
            pid = 1

            def wait(self, timeout=None):
                return 0

            def poll(self):
                return None

            def terminate(self):
                outer.ended.append("terminate")
        job.process = Proc()
        jobs._jobs[job.id] = job
        if first_line:
            jobs._add_output(job, first_line)
        self.result = 0
        monkeypatch.setattr(runner, "WSL_START_WAIT", 0.05)
        monkeypatch.setattr(runner.subprocess, "run", lambda argv, **kw: self.killed.append(argv) or
                            subprocess.CompletedProcess(argv, self.result, b"No such process"))


def test_stop_inside_wsl_signals_the_group_there(fake_workspace, monkeypatch):
    jobs = JobManager(str(fake_workspace))
    wsl = WslJob(jobs, monkeypatch)
    assert wsl.job.wsl_group == 4711 and "4711" in texts(wsl.job, "system")[0] and not texts(wsl.job, "stdout")
    assert jobs.stop_job(wsl.job.id)[0] and jobs.stop_job(wsl.job.id)[0]
    assert wsl.killed == [["wsl", "-d", "Ubuntu", "-u", "root", "--exec", "kill", "-TERM", "--", "-4711"]]
    assert wsl.ended == []          # wsl.exe goes on and shows the cleanup


def test_warnings_of_wsl_come_before_the_process_group(fake_workspace, monkeypatch):
    jobs = JobManager(str(fake_workspace))
    wsl = WslJob(jobs, monkeypatch, "wsl: a proxy was detected")
    jobs._add_output(wsl.job, "4711\r")
    jobs._add_output(wsl.job, "4712")
    assert wsl.job.wsl_group == 4711 and texts(wsl.job, "stdout") == ["wsl: a proxy was detected", "4712"]


@pytest.mark.parametrize("first_line, result", [("4711", 1), (None, 0), ("There is no distribution", 0)])
def test_stop_inside_wsl_falls_back_to_ending_wsl(fake_workspace, monkeypatch, first_line, result):
    jobs = JobManager(str(fake_workspace))
    wsl = WslJob(jobs, monkeypatch, first_line)
    wsl.result = result
    assert jobs.stop_job(wsl.job.id)[0] and wsl.ended == ["terminate"]
    assert "Ending wsl.exe" in " ".join(texts(wsl.job, "system"))
    if first_line and not first_line.isdigit():
        assert texts(wsl.job, "stdout") == [first_line]


@pytest.mark.skipif(os.name != "nt", reason="needs wsl.exe")
def test_stop_and_settings_through_the_real_wsl(fake_workspace, panel_settings):
    if not shutil.which("wsl") or subprocess.run(["wsl", "--exec", "python3", "-c", "pass"], timeout=60).returncode:
        pytest.skip("no WSL distribution with python3")
    jobs = JobManager(str(fake_workspace))
    code = "import json, os; print(json.dumps([os.environ.get(n) for n in %r]), flush=True)\n%s" % (
        ["FIRMAE_DB_PASSWORD", "FIRMAE_MAX_PARALLEL", "FIRMAE_DIR"], SLEEPER)
    name = "a$(touch MARK) (1) \u00fc.bin"
    job = spawn(jobs, "wsl", "--cd", "/", "--exec", "env", "FIRMAE_DB_PORT=1", "python3", "-c", code, name)
    wait_for(lambda: "ready" in texts(job), 30)
    assert json.loads(texts(job, "stdout")[0]) == [SECRET, "2", None]
    assert jobs.stop_job(job.id)[0] and jobs.stop_job(job.id)[0]
    assert job.wait_finished(20)
    assert "cleaned" in texts(job) and (job.status, job.exit_code) == ("stopped", 143)


# ------------------------------------------------------------------ live log

def events(srv, job, query="", **headers):
    connection = http.client.HTTPConnection(*srv.server_address[:2], timeout=10)
    try:
        connection.request("GET", "/api/jobs/%s/stream?ticket=%s&%s" % (job.id, job.ticket, query),
                           headers=dict(headers, Cookie=session_cookie(srv)))
        text = connection.getresponse().read().decode("utf-8")
    finally:
        connection.close()
    result = []
    for block in text.split("\n\n")[:-1]:
        fields = dict(line.split(": ", 1) for line in block.split("\n"))
        result.append((fields["event"], fields.get("id"), json.loads(fields["data"])))
    return result


def test_a_stream_goes_on_where_it_was_cut(gui_server):
    _, srv = gui_server
    job = finished_job("line %d" % i for i in range(1, 11))
    job.mark_finished(0)
    srv.jobs._jobs[job.id] = job

    def numbers(*args, **kw):
        return [data["seq"] for kind, _, data in events(srv, job, *args, **kw) if kind == "log"]
    assert numbers() == list(range(1, 11))
    assert all(int(number) == data["seq"] for kind, number, data in events(srv, job) if kind == "log")
    assert numbers("from=7") == [8, 9, 10]
    assert numbers("from=2", **{"Last-Event-ID": "9"}) == [10]          # the browser's own reconnect
    assert numbers("from=10") == [] and numbers("from=x") == list(range(1, 11))
    assert [kind for kind, _, _ in events(srv, job, "from=10")] == ["status", "done"]


def test_a_gap_in_the_log_is_shown(gui_server, monkeypatch):
    _, srv = gui_server
    monkeypatch.setattr(runner, "MAX_LOG_LINES", 100)
    job = finished_job("line %d" % i for i in range(1, 1001))
    job.mark_finished(0)
    srv.jobs._jobs[job.id] = job
    log = [data for kind, _, data in events(srv, job, "from=10") if kind == "log"]
    assert (log[0]["seq"], log[0]["stream"]) == (900, "system") and "890 lines are missing" in log[0]["text"]
    assert [line["seq"] for line in log[1:]] == list(range(901, 1001))


def test_a_slow_reader_gets_every_line(gui_server, monkeypatch):
    """The lines used to wait in a queue of 1000 per reader and were lost beyond that."""
    _, srv = gui_server
    job = finished_job()
    srv.jobs._jobs[job.id] = job
    original = server.FirmAEHandler._json

    def slowly(data):
        if data.get("seq") == 1:
            for i in range(4000):
                job.append_line("more")
            job.mark_finished(0)
        return original(data)
    monkeypatch.setattr(server.FirmAEHandler, "_json", staticmethod(slowly))
    threading.Timer(0.1, job.append_line, ("first",)).start()
    assert sum(1 for kind, _, _ in events(srv, job) if kind == "log") == 4001


def test_status_reaches_the_page_while_lines_flow(gui_server):
    _, srv = gui_server
    job = finished_job(["[*] extract"])
    srv.jobs._jobs[job.id] = job
    threading.Timer(0.2, lambda: (job.append_line("[IID] 12"), time.sleep(0.2), job.mark_finished(0))).start()
    seen = events(srv, job)
    assert any(kind == "status" and data["iid"] == 12 and data["status"] == "running" for kind, _, data in seen)


def test_output_without_newlines_is_not_collected(fake_workspace):
    jobs = JobManager(str(fake_workspace))
    job = spawn_python(jobs, "import sys, time; sys.stdout.write('\\u00fc' * 50000); sys.stdout.flush(); "
                             "time.sleep(1.5)",
                       env_overrides={"PYTHONIOENCODING": "utf-8"})
    wait_for(lambda: len(texts(job, "stdout")) >= 5, 1.4 if os.name != "nt" else 10)      # before it has ended
    assert job.wait_finished(10)
    pieces = texts(job, "stdout")
    assert max(map(len, pieces)) == runner.MAX_LINE_CHARS and "".join(pieces) == "\u00fc" * 50000


def test_the_kept_log_has_a_size_limit(monkeypatch):
    monkeypatch.setattr(runner, "MAX_LOG_CHARS", 10_000)
    job = finished_job("x" * 1000 for _ in range(50))
    assert len(texts(job)) == 10 and job.summary()["line_count"] == 50


@pytest.mark.skipif(not os.path.exists("/proc/self/io"), reason="counts the read calls in /proc/self/io")
def test_output_is_read_in_blocks(fake_workspace):
    def reads():
        with open("/proc/self/io") as f:
            return int(re.search(r"^syscr: ([0-9]+)", f.read(), re.M).group(1))
    jobs = JobManager(str(fake_workspace))
    before = reads()
    job = spawn_python(jobs, "import sys; sys.stdout.write(('x' * 99 + '\\n') * 10000)")
    assert job.wait_finished(60) and job.summary()["line_count"] == 10002
    assert reads() - before < 100_000               # one million bytes; it used to be one call for each


def test_history_is_trimmed_while_the_oldest_job_runs(fake_workspace, monkeypatch):
    monkeypatch.setattr(runner, "MAX_JOBS_KEPT", 3)
    jobs = JobManager(str(fake_workspace))
    oldest = finished_job()
    jobs._jobs["oldest"] = oldest
    ids = []
    for _ in range(5):
        job = spawn_python(jobs, "pass")
        assert job.wait_finished(10)
        ids.append(job.id)
    assert list(jobs._jobs) == ["oldest"] + ids[-2:]


@pytest.mark.parametrize("line, iid", [
    ("[IID] 12", 12), ("[+] docker0_fw_v1.2.bin_1a2b3c4d (34) emulation finished. (12.3000s)", 34),
    ("12:00:00 host root[1] ERROR [-] docker0_fw_1a2b3c4d (56) emulation failed. (1.0s)", 56),
    ("[-] docker0_fw_1a2b3c4d: exit 50 (UNREACHABLE): no web (log: scratch/78/fw.bin.log)", 78),
    ("[*] docker0_7_1a2b3c4d log: scratch/docker0_7_1a2b3c4d.log", None), ("[IID] 012", None),
    ("firmware (99) emulation of [IID] 5", None)])
def test_image_id_in_the_output(line, iid):
    job = finished_job([line])
    assert job.iid == iid


# ------------------------------------------------------------------ file names that are not valid Unicode

@pytest.fixture
def odd_firmware(fake_workspace):
    if os.name == "nt":
        name = "bad\udcffname.bin"
        (fake_workspace / "firmwares" / name).write_bytes(b"x")
    else:
        with open(os.fsencode(fake_workspace) + b"/firmwares/bad\xffname.bin", "wb") as f:
            f.write(b"x")
        name = "bad\udcffname.bin"
    return name


def test_a_name_that_is_not_unicode_does_not_break_the_list(gui_server, odd_firmware):
    base, _ = gui_server
    status, data = _http_json(base + "/api/firmwares")
    assert status == 200
    shown = {fw["display"]: fw["path"] for fw in data["firmwares"]}
    assert shown == {"bad\\xffname.bin": odd_firmware, "dlink/DIR-868L.zip": "dlink/DIR-868L.zip"}
    assert _http_json(base + "/api/status")[0] == 200


@posix_only
def test_a_name_that_is_not_unicode_can_be_run_and_deleted(gui_server, fake_workspace, odd_firmware, monkeypatch):
    base, srv = gui_server
    monkeypatch.setattr(runner.sys, "executable", shutil.which("echo"))      # instead of docker-helper.py
    status, data = _http_json(base + "/api/jobs", "POST", {
        "runner": "docker", "mode": "check", "firmware": odd_firmware}, TOKEN)
    assert status == 201 and "bad\\xffname.bin" in data["job"]["label"]
    job = srv.jobs.get_job(data["job"]["id"])
    assert job.cmd[-1] == str(fake_workspace.resolve() / "firmwares" / odd_firmware)
    assert job.wait_finished(10) and job.exit_code == 0
    assert _http_json(base + "/api/jobs")[0] == _http_json("%s/api/jobs/%s" % (base, job.id))[0] == 200
    assert events(srv, job)[-1][0] == "done"
    status, data = _http_json(base + "/api/firmwares", "DELETE", {"path": odd_firmware}, TOKEN)
    assert (status, data["deleted"]) == (200, "bad\\xffname.bin")
    assert os.listdir(fake_workspace / "firmwares") and not any(
        "name.bin" in name for name in os.listdir(fake_workspace / "firmwares"))


def test_only_valid_folder_names_are_brands(fake_workspace):
    for folder in ("tp-link", "my firmware"):
        (fake_workspace / "firmwares" / folder).mkdir()
        (fake_workspace / "firmwares" / folder / "a.bin").write_bytes(b"x")
    assert {fw["path"]: fw["guessed_brand"] for fw in inspector.list_firmwares(str(fake_workspace))} == {
        "dlink/DIR-868L.zip": "dlink", "tp-link/a.bin": "tp-link", "my firmware/a.bin": ""}


# ------------------------------------------------------------------ uploads and firmae.config

def upload(base, name, body):
    return _http_json(base + "/api/firmwares/upload", "POST", body, dict(TOKEN, **{"X-Firmware-Filename": name}))


def test_uploads_of_one_name_replace_it_one_after_the_other(gui_server, fake_workspace, monkeypatch):
    base, _ = gui_server
    inside, most = [], []
    original = server.replace_file

    def slow(source, target):
        inside.append(1)
        most.append(len(inside))
        time.sleep(0.1)
        original(source, target)
        inside.pop()
    monkeypatch.setattr(server, "replace_file", slow)
    results = []
    threads = [threading.Thread(target=lambda b=b: results.append(upload(base, "same.bin", b)))
               for b in (b"a" * 10, b"b" * 20, b"c" * 30)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(20)
    assert [status for status, _ in results] == [201] * 3 and max(most) == 1
    assert (fake_workspace / "firmwares" / "same.bin").read_bytes() in (b"a" * 10, b"b" * 20, b"c" * 30)


def test_upload_over_a_file_in_use_is_a_conflict(gui_server, fake_workspace, monkeypatch):
    base, _ = gui_server
    path = fake_workspace / "firmwares" / "used.bin"
    path.write_bytes(b"old")
    if os.name == "nt":
        with open(path, "rb"):
            status, data = upload(base, "used.bin", b"new")
    else:
        def refuse(source, target):
            raise PermissionError(13, "in use")
        monkeypatch.setattr(server, "replace_file", refuse)
        status, data = upload(base, "used.bin", b"new")
    assert status == 409 and "in use" in data["error"]
    assert path.read_bytes() == b"old" and not list(path.parent.glob(".upload-*"))


def test_parallel_saves_leave_a_complete_config(fake_workspace):
    root = str(fake_workspace)
    path = fake_workspace / "firmae.config"
    if os.name != "nt":
        path.chmod(0o754)
    before = sorted(os.listdir(fake_workspace))
    errors = []

    def save(value):
        try:
            for _ in range(15):
                assert config_io.update_config(root, {"TIMEOUT": value})["TIMEOUT"] in range(100, 108)
                assert path.read_text(encoding="utf-8").endswith("PSQL_IP=127.0.0.1\nfi\n") or os.name == "nt"
        except Exception as e:
            errors.append(e)
    threads = [threading.Thread(target=save, args=(100 + i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert not errors and sorted(os.listdir(fake_workspace)) == before
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o754


def test_a_save_changes_nothing_but_the_values(fake_workspace):
    path = fake_workspace / "firmae.config"
    lines = path.read_bytes().replace(b"\r\n", b"\n").split(b"\n")
    assert b"FIRMAE_NET=true" in lines
    odd = b"# caf\xe9 \xc3\xbc \xe2\x80\xa8 x\x0cy\x85"
    for end in (b"\r\n", b"\n"):
        for tail in (b"", end):
            old = end.join([odd] + lines).rstrip() + end + odd + tail
            path.write_bytes(old)
            config_io.update_config(str(fake_workspace), {"FIRMAE_NET": False})
            assert path.read_bytes() == old.replace(b"FIRMAE_NET=true", b"FIRMAE_NET=false")
    mixed = b"\r\n".join(lines[:5]) + b"\r\n" + b"\n".join(lines[5:])
    path.write_bytes(mixed)
    config_io.update_config(str(fake_workspace), {})
    assert path.read_bytes() == mixed


@pytest.mark.parametrize("name", ["readme.md.", "README.md. .", "ReadMe.MD ", "readme.md"])
def test_an_upload_does_not_replace_the_readme(gui_server, fake_workspace, name):
    base, _ = gui_server
    readme = fake_workspace / "firmwares" / "README.md"
    readme.write_text("notes")
    status, _ = upload(base, name.replace(" ", "%20"), b"firmware")
    assert readme.read_text() == "notes"
    assert (status == 400) == (name != "README.md. .")          # a space inside becomes "_"


def test_switching_firmae_etc_keeps_the_timeouts_of_both_branches(fake_workspace):
    root = str(fake_workspace)

    def pairs(**updates):
        cfg = config_io.update_config(root, updates)
        return [cfg[k + e] for e in ("_ETC_TRUE", "_ETC_FALSE") for k in ("TIMEOUT", "CHECK_TIMEOUT")]
    # what the form of the active branch showed
    assert pairs(FIRMAE_ETC=False, TIMEOUT=360, CHECK_TIMEOUT=360) == [360, 360, 60, 60]
    assert pairs(FIRMAE_ETC=True, TIMEOUT=60, CHECK_TIMEOUT=60) == [360, 360, 60, 60]
    # a new value is meant for the branch that becomes active
    assert pairs(FIRMAE_ETC=False, TIMEOUT=100, CHECK_TIMEOUT=360) == [360, 360, 100, 60]
    # the page names the branches
    assert pairs(FIRMAE_ETC=True, TIMEOUT_ETC_TRUE=400, CHECK_TIMEOUT_ETC_TRUE=410,
                 TIMEOUT_ETC_FALSE=60, CHECK_TIMEOUT_ETC_FALSE=61) == [400, 410, 60, 61]
    with pytest.raises(ValueError, match="TIMEOUT_ETC_FALSE must be"):
        pairs(TIMEOUT_ETC_FALSE=5)


# ------------------------------------------------------------------ containers

CONTAINER = "abcdef01" * 8


@pytest.fixture
def fake_docker(monkeypatch):
    """Records the docker commands; `state` and the pipeline's end can be chosen."""
    class Docker:
        calls, state, polls, stop_result = [], "running", 1, (0, "ok", "")

        def run(self, args, timeout=15):
            if args[0] == "ps":
                return 0, json.dumps({"ID": CONTAINER, "Names": "docker0_fw_1a2b3c4d", "State": self.state}), ""
            self.calls.append(args)
            if args[0] == "exec":
                if args[2] != "pgrep":
                    return 0, "", ""
                self.polls -= 1
                return (1 if self.polls < 0 else 0), "", ""
            return self.stop_result
    docker = Docker()
    docker.calls = []
    monkeypatch.setattr(docker_mgr, "docker_available", lambda: True)
    monkeypatch.setattr(docker_mgr, "_run_docker", docker.run)
    monkeypatch.setattr("firmae.time.sleep", lambda s: None)
    return docker


@pytest.mark.parametrize("action, last", [("stop", ["stop"]), ("remove", ["rm", "-f"]), ("restart", ["restart"])])
def test_containers_clean_up_before_they_are_stopped(fake_docker, action, last):
    from firmae import FIND_PIPELINE, RELEASE_LOOPS, STOP_PIPELINE
    assert docker_mgr.container_action("docker0_fw_1a2b3c4d", action) == (True, "ok")
    run = ["exec", CONTAINER]
    assert fake_docker.calls == [run + ["bash", "-c", STOP_PIPELINE], run + list(FIND_PIPELINE),
                                 run + list(FIND_PIPELINE), run + ["bash", "-c", RELEASE_LOOPS], last + [CONTAINER]]
    assert docker_mgr.container_action("customer_postgres", action)[0] is False
    assert len(fake_docker.calls) == 5              # nothing for a container that is not ours
    fake_docker.state = "exited"
    assert docker_mgr.container_action(CONTAINER, action)[0]
    assert fake_docker.calls[5:] == [last + [CONTAINER]]


BAD_NAMES = ("customer_postgres", "-f", "a%20b", "%2e%2e%2fx")         # the first one is valid, but not ours


@pytest.mark.parametrize("action, last", [("stop", ["stop"]), ("remove", ["rm", "-f"]), ("restart", ["restart"])])
def test_container_actions_over_http(gui_server, fake_docker, action, last):
    url = gui_server[0] + "/api/docker/containers/%s/" + action
    ours = url % "docker0_fw_1a2b3c4d"
    assert without_login(ours, "POST") == _http_json(ours, "POST", {}, {"X-FirmAE-Token": ""})[0] == 401
    assert _http_json(ours)[0] == _http_json(ours + "x", "POST", {})[0] == 404
    for name in BAD_NAMES:
        status, answer = _http_json(url % name, "POST", {})
        assert status == 400 and "container" in answer["error"].lower(), name
    assert fake_docker.calls == []
    assert _http_json(ours, "POST", {}) == (200, {"ok": True, "message": "ok"})
    assert fake_docker.calls[-1] == last + [CONTAINER]
    fake_docker.stop_result = (1, "", "permission denied")
    assert _http_json(ours, "POST", {}) == (400, {"error": "permission denied"})


def test_container_logs_over_http(gui_server, fake_docker):
    url = gui_server[0] + "/api/docker/containers/%s/logs"
    ours = url % "docker0_fw_1a2b3c4d"
    assert without_login(ours) == _http_json(ours, headers={"X-FirmAE-Token": ""})[0] == 401
    assert _http_json(ours, "POST", {})[0] == 404
    for name in BAD_NAMES:
        status, answer = _http_json(url % name)
        assert status == 400 and "container" in answer["error"].lower(), name
    assert fake_docker.calls == []
    for query, tail in (("", "200"), ("?tail=50", "50"), ("?tail=x", "200"), ("?tail=99999", "2000")):
        assert _http_json(ours + query) == (200, {"container": "docker0_fw_1a2b3c4d", "logs": "ok"})
        assert fake_docker.calls[-1] == ["logs", "--tail", tail, CONTAINER]
    fake_docker.stop_result = (1, "", "permission denied")
    assert _http_json(ours) == (400, {"error": "permission denied"})


def test_second_click_does_not_stop_a_container_twice(fake_docker, monkeypatch):
    answers = []
    monkeypatch.setattr(docker_mgr, "wind_down", lambda run: answers.append(
        docker_mgr.container_action(CONTAINER, "remove")))
    assert docker_mgr.container_action(CONTAINER, "stop")[0]
    assert answers == [(False, "This container is already being stopped")]
    assert fake_docker.calls == [["stop", CONTAINER]]
    assert docker_mgr.container_action(CONTAINER, "stop")[0]        # and it can be stopped again


@pytest.mark.parametrize("message, ok", [
    ("Error response from daemon: No such container: abc", True),
    ("Error: removal of container abc is already in progress", True), ("permission denied", False)])
def test_a_container_that_its_helper_removed_meanwhile_is_stopped(fake_docker, message, ok):
    fake_docker.stop_result = (1, "", message)
    assert docker_mgr.container_action(CONTAINER, "stop")[0] is ok


def test_wind_down_learns_when_docker_does_not_answer(monkeypatch):
    results = []
    monkeypatch.setattr(docker_mgr, "wind_down", lambda run: results.append(run(["true"], 5)))
    monkeypatch.setattr(docker_mgr, "_run_docker", lambda args, timeout: (-1, "", "timed out"))
    docker_mgr._wind_down(CONTAINER)
    assert results == [None]
