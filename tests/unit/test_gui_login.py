"""Signing in to the web panel, and how the panel starts and ends (gui/)."""

import contextlib
import http.client
import json
import os
import pathlib
import re
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

from gui import __main__ as cli
from gui import security, server
from gui.runner import Job
from gui.server import FirmAEHTTPServer
from test_gui import _http_json, fake_workspace, gui_server, session_cookie  # noqa: F401  (fixtures)

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX signals and file modes")


def get(srv, path, method="GET", **headers):
    """(status, headers, text) for a client that has nothing but `headers`."""
    connection = http.client.HTTPConnection(*srv.server_address[:2], timeout=10)
    try:
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        return response.status, response.headers, response.read().decode("utf-8")
    finally:
        connection.close()


@contextlib.contextmanager
def second_panel(root):
    srv = FirmAEHTTPServer(("127.0.0.1", 0), root=str(root))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("path", ["/", "/index.html", "/app.js", "/styles.css", "/nothing", "/api/status",
                                  "/api/firmwares", "/api/config", "/api/jobs", "/api/jobs/" + "a" * 12 + "/stream",
                                  "/?token=", "/?token=wrong", "/?token=%ff%00", "/app.js?token=wrong"])
def test_nothing_but_the_login_page_without_the_token(gui_server, path):
    _, srv = gui_server
    for cookie in ({}, {"Cookie": srv.cookie_name + "=wrong"}, {"Cookie": srv.cookie_name + "=" + srv.login_token}):
        status, headers, text = get(srv, path, **cookie)
        assert status == 401 and "Set-Cookie" not in headers
        for secret in (srv.csrf_token, srv.session, srv.login_token):
            assert secret not in text
        if path.startswith("/api/"):
            assert json.loads(text)["reason"] == "login"
        else:
            assert "terminal" in text and "<script" not in text
            # what else can be the reason, in both languages
            assert "çerezlere ve site verilerine izin ver" in text and "allow cookies and site data" in text
    # nor does the token work anywhere else than in the address that is printed
    assert get(srv, "/app.js?token=" + srv.login_token)[0] == 401
    assert get(srv, "/api/config?token=" + srv.login_token)[0] == 401


def test_the_cookie_alone_opens_nothing_but_the_empty_page(gui_server, fake_workspace):
    """Browsers send it to every port of 127.0.0.1: whoever listens on one of them has it."""
    _, srv = gui_server
    summary = srv.jobs._spawn_job(kind="emulation", label="x", mode="check", runner="local", brand="auto",
                                  firmware_rel="x", cmd=[sys.executable, "-c", "print('private')"], env_overrides={})
    job = srv.jobs.get_job(summary["id"])
    assert job.wait_finished(10)
    stolen = {"Cookie": session_cookie(srv)}
    before = (fake_workspace / "firmae.config").read_bytes()
    seen = ""
    for path in ("/", "/index.html", "/app.js", "/styles.css", "/?token=", "/?token=old", "/nothing"):
        status, headers, text = get(srv, path, **stolen)
        assert status in (200, 404) and "Set-Cookie" not in headers
        seen += text
    for key in ({}, {"X-FirmAE-Token": ""}, {"X-FirmAE-Token": srv.session}, {"X-FirmAE-Token": job.ticket}):
        for method, path in (
                ("GET", "/api/status"), ("GET", "/api/config"), ("GET", "/api/jobs"), ("GET", "/api/jobs/" + job.id),
                ("GET", "/api/firmwares"), ("GET", "/api/scratch/1"), ("GET", "/api/nothing"), ("GET", "/api/stream"),
                ("GET", "/api/scratch/1/logs/stream"), ("GET", "/api/jobs/%s/stream/" % job.id),
                ("GET", "/api/jobs/%s%%2fstream?ticket=%s" % (job.id, job.ticket)),
                ("GET", "/api/jobs/x/%s/stream" % job.id),
                ("POST", "/api/jobs"), ("POST", "/api/jobs/%s/stop" % job.id), ("POST", "/api/docker/build"),
                ("PUT", "/api/config"), ("DELETE", "/api/firmwares?path=dlink/DIR-868L.zip")):
            status, _, text = get(srv, path, method, **stolen, **key)
            assert (status, json.loads(text)["reason"]) == (401, "login"), (method, path)
            seen += text
    for query in ("", "?ticket=", "?ticket=" + srv.session, "?ticket=x&ticket=" + job.ticket):
        status, _, text = get(srv, "/api/jobs/%s/stream%s" % (job.id, query), **stolen)
        assert status == 404
        seen += text
    for secret in (srv.csrf_token, srv.login_token, srv.session, job.ticket, "private"):
        assert secret not in seen
    assert (fake_workspace / "firmae.config").read_bytes() == before
    assert (fake_workspace / "firmwares" / "dlink" / "DIR-868L.zip").is_file()


def test_the_ticket_opens_the_live_log_of_one_job(gui_server):
    _, srv = gui_server
    jobs = []
    for text in ("one", "two"):
        summary = srv.jobs._spawn_job(kind="emulation", label="x", mode="check", runner="local", brand="auto",
                                      firmware_rel="x", cmd=[sys.executable, "-c", "print(%r)" % text],
                                      env_overrides={})
        jobs.append(srv.jobs.get_job(summary["id"]))
        assert jobs[-1].wait_finished(10)
    cookie = {"Cookie": session_cookie(srv)}
    one, two = jobs
    listed = json.loads(get(srv, "/api/jobs", **cookie, **{"X-FirmAE-Token": srv.csrf_token})[2])["jobs"]
    assert {job["id"]: job["ticket"] for job in listed} == {one.id: one.ticket, two.id: two.ticket}
    stream = "/api/jobs/%s/stream?ticket=%s"
    status, _, text = get(srv, stream % (one.id, one.ticket), **cookie)
    assert status == 200 and '"text": "one"' in text
    assert get(srv, stream % (one.id, two.ticket), **cookie)[0] == 404
    assert get(srv, stream % (one.id, one.ticket))[0] == 401                    # nor without the cookie


@pytest.mark.parametrize("method, path", [("POST", "/api/jobs"), ("POST", "/api/firmwares/upload"),
                                          ("PUT", "/api/config"), ("DELETE", "/api/firmwares?path=dlink/DIR-868L.zip")])
def test_the_csrf_token_alone_changes_nothing(gui_server, fake_workspace, method, path):
    _, srv = gui_server
    before = (fake_workspace / "firmae.config").read_bytes()
    status, _, text = get(srv, path, method, **{"X-FirmAE-Token": srv.csrf_token})
    assert status == 401 and json.loads(text)["reason"] == "login"
    assert (fake_workspace / "firmwares" / "dlink" / "DIR-868L.zip").is_file()
    assert (fake_workspace / "firmae.config").read_bytes() == before


def test_the_printed_link_signs_a_browser_in(gui_server):
    base, srv = gui_server
    link = srv.login_url
    assert link.startswith(base + "/?token=") and len(link.partition("token=")[2]) >= 32
    path = link[len(base):]
    # a reload, a second tab and a second browser: the link stays valid until the panel ends
    for _ in range(2):
        status, headers, text = get(srv, path)
        assert status == 200
        cookie, *attributes = headers["Set-Cookie"].split("; ")
        assert cookie == session_cookie(srv)
        assert {"HttpOnly", "SameSite=Strict", "Path=/"} == set(attributes)
        # on to the address without the token; the page takes the key from there (app.js)
        assert 'http-equiv="refresh" content="0; url=/#key=%s"' % srv.csrf_token in text
        assert srv.login_token not in text and srv.session not in text
        assert headers["Referrer-Policy"] == "no-referrer" and headers["Cache-Control"] == "no-store"
        for page in ("/", "/", "/app.js"):
            assert get(srv, page, Cookie=cookie)[0] == 200
    assert get(srv, "/api/config", Cookie=cookie, **{"X-FirmAE-Token": srv.csrf_token})[0] == 200
    # an old link in a browser that is signed in already
    status, headers, text = get(srv, "/?token=old", Cookie=cookie)
    assert status == 200 and "Set-Cookie" not in headers and 'content="0; url=/"' in text
    assert srv.csrf_token not in text


def test_foreign_cookies_do_not_sign_anybody_out(gui_server):
    """127.0.0.1 is one site for all ports: emulated devices set cookies there as well."""
    _, srv = gui_server
    mine = session_cookie(srv)
    key = {"X-FirmAE-Token": srv.csrf_token}
    for header in ('a="x; b@=1; ; =; ' + mine, mine + "; " + srv.cookie_name + "=other", "x=1;" + mine + ";y"):
        assert get(srv, "/api/config", Cookie=header, **key)[0] == 200
    assert get(srv, "/api/config", Cookie="x" + mine, **key)[0] == 401


def test_a_page_from_before_the_restart_is_told_so(gui_server, fake_workspace):
    _, old = gui_server
    with second_panel(fake_workspace) as new:
        assert {old.login_token, old.session, old.csrf_token}.isdisjoint({new.login_token, new.session, new.csrf_token})
        for path in ("/api/jobs", "/api/jobs/" + "a" * 12 + "/stream"):
            status, _, text = get(new, path, Cookie="%s=%s" % (new.cookie_name, old.session))
            assert status == 401 and json.loads(text)["reason"] == "login"
            assert "open the link shown in the terminal" in json.loads(text)["error"]
        # signed in again in another tab: the cookie is new, the key of the old page is not
        for method in ("GET", "POST"):
            status, _, text = get(new, "/api/jobs", method,
                                  Cookie=session_cookie(new), **{"X-FirmAE-Token": old.csrf_token})
            assert status == 401 and json.loads(text)["reason"] == "login"
        # two panels at the same time do not sign each other out
        both = {"Cookie": session_cookie(new) + "; " + session_cookie(old)}
        assert get(new, "/", **both)[0] == get(old, "/", **both)[0] == 200


def test_host_and_origin_are_checked_for_signed_in_browsers_too(gui_server):
    _, srv = gui_server
    signed_in = {"Cookie": session_cookie(srv), "X-FirmAE-Token": srv.csrf_token}
    assert get(srv, "/", Host="evil.example", **signed_in)[0] == 400
    assert get(srv, "/?token=" + srv.login_token, Host="evil.example")[0] == 400
    status, _, text = get(srv, "/api/jobs", "POST", Origin="http://127.0.0.1:1", **signed_in)
    assert status == 403 and "Cross-origin" in text


def test_the_token_is_not_logged(gui_server, capfd):
    _, srv = gui_server
    half = srv.login_token[:-1]
    assert get(srv, "/?token=" + half)[0] == 401
    assert get(srv, "/?a=1&TOKEN=" + srv.login_token + "&b=2")[0] == 401
    assert get(srv, "/?token=" + srv.login_token, Host="evil.example")[0] == 400
    assert get(srv, "/api/jobs/" + "a" * 12 + "/stream?ticket=abc&from=2", Cookie=session_cookie(srv))[0] == 404
    err = capfd.readouterr().err
    assert err.count("=***") >= 4 and half not in err and "&b=2" in err and "abc" not in err


def test_secrets_are_compared_in_constant_time(gui_server, monkeypatch):
    _, srv = gui_server
    compared = []
    original = security.hmac.compare_digest
    monkeypatch.setattr(security.hmac, "compare_digest", lambda a, b: compared.append(b) or original(a, b))
    get(srv, "/?token=x")
    get(srv, "/api/jobs", "POST", Cookie=session_cookie(srv), **{"X-FirmAE-Token": "x\xff"})
    assert {s.encode() for s in (srv.login_token, srv.session, srv.csrf_token)} == set(compared)


@pytest.mark.skipif(os.name != "nt", reason="SO_REUSEADDR only shares a listening port on Windows")
def test_nobody_else_can_listen_on_the_panels_port(gui_server):
    import socket
    _, srv = gui_server
    with socket.socket() as other:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with pytest.raises(OSError):
            other.bind(srv.server_address)
    with pytest.raises(OSError):
        FirmAEHTTPServer(srv.server_address, root=srv.firmae_root)


def test_a_wrong_root_is_an_error(fake_workspace, tmp_path_factory, monkeypatch, capfd):
    """It used to take the current folder instead: jobs and changes went there."""
    monkeypatch.chdir(fake_workspace)
    wrong = str(tmp_path_factory.mktemp("wrong"))
    monkeypatch.setattr(cli, "FirmAEHTTPServer", None)
    assert cli.main(["--root", wrong, "--no-browser", "--port", "0"]) == 2
    err = capfd.readouterr().err
    assert wrong in err and "firmae.config" in err
    assert cli.find_firmae_root(None) == os.getcwd()


def test_a_used_port_is_a_message_not_a_traceback(gui_server, fake_workspace, capfd):
    _, srv = gui_server
    assert cli.main(["--root", str(fake_workspace), "--no-browser", "--port", str(srv.server_address[1])]) == 1
    assert "--port" in capfd.readouterr().err


# ------------------------------------------------------------------ refused requests with a body

def raw(srv, data, timeout=10):
    import socket
    with socket.create_connection(srv.server_address[:2], timeout=timeout) as s:
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        answer = b""
        while block := s.recv(65536):
            answer += block
    return answer


@pytest.mark.parametrize("signed_in", [False, True])
def test_body_of_a_refused_request_is_not_the_next_request(gui_server, signed_in):
    _, srv = gui_server
    inner = b"GET /inner HTTP/1.1\r\nHost: localhost\r\n\r\n"
    cookie = b"Cookie: %s\r\n" % session_cookie(srv).encode() if signed_in else b""
    refused = b"POST /api/jobs HTTP/1.1\r\nHost: localhost\r\n" + cookie
    following = b"GET /app.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" + cookie + b"\r\n"
    answer = raw(srv, refused + b"Content-Length: %d\r\n\r\n" % len(inner) + inner + following)
    statuses = re.findall(rb"HTTP/1\.1 ([0-9]{3})", answer)
    assert statuses == ([b"401", b"200"] if signed_in else [b"401", b"401"])
    # where the body ends is not known: the connection ends with the answer
    for length in (b"Transfer-Encoding: chunked\r\n", b"Content-Length: 5\r\nContent-Length: 6\r\n",
                   b"Content-Length: x\r\n"):
        answer = raw(srv, refused + length + b"\r\n" + inner + following)
        assert re.findall(rb"HTTP/1\.1 ([0-9]{3})", answer) == statuses[:1]


def test_requests_without_headers_are_refused(gui_server, capfd):
    """HTTP/0.9: newer Python versions leave `headers` a plain dict there."""
    _, srv = gui_server
    for data in (b"GET /\r\n\r\n", b"GET /api/config\r\nHost: localhost\r\n\r\n",
                 b"GET /?token=%s\r\nHost: localhost\r\n\r\n" % srv.login_token.encode()):
        answer = raw(srv, data)
        assert b"505" in answer and b"key=" not in answer
    assert "Traceback" not in capfd.readouterr().err


def test_a_large_refused_upload_still_gets_its_answer(gui_server, monkeypatch):
    _, srv = gui_server
    monkeypatch.setattr(server, "LINGER_SECONDS", 5)
    body = b"x" * (8 << 20)
    for path, headers, expected in (
            ("/api/firmwares/upload", {}, 401),
            ("/api/firmwares/upload", {"Cookie": session_cookie(srv), "X-FirmAE-Token": srv.csrf_token,
                                       "X-Firmware-Filename": "readme.md"}, 400),
            ("/api/jobs", {"Cookie": session_cookie(srv), "X-FirmAE-Token": srv.csrf_token}, 400)):
        request = urllib.request.Request("http://127.0.0.1:%d%s" % (srv.server_address[1], path), data=body,
                                         headers=headers, method="POST")
        with pytest.raises(urllib.error.HTTPError) as error:      # not a connection reset
            urllib.request.build_opener().open(request, timeout=10)
        assert error.value.code == expected and json.loads(error.value.read())["error"]


# ------------------------------------------------------------------ start and end of the program

@posix_only
def test_the_browser_gets_a_private_file_instead_of_the_token(tmp_path, monkeypatch, fake_workspace):
    """Every account can read the arguments of xdg-open and of the browser."""
    monkeypatch.setenv("HOME", str(tmp_path))
    with second_panel(fake_workspace) as srv:
        address, page = cli.browser_address(srv.login_url)
        assert srv.login_token not in address and address == pathlib.Path(page).as_uri()
        assert os.path.dirname(page) == str(tmp_path) and not os.path.basename(page).startswith(".")
        assert stat.S_IMODE(os.stat(page).st_mode) == 0o600
        assert 'content="0; url=%s"' % srv.login_url in pathlib.Path(page).read_text()
        opened = []

        def browser(url):
            opened.append(url)
            assert get(srv, srv.login_url.partition(str(srv.server_address[1]))[2])[0] == 200
            return True
        monkeypatch.setattr(cli.webbrowser, "open", browser)
        cli.open_browser(srv, address, page)
        assert opened == [address] and not os.path.exists(page)


@posix_only
def test_root_gets_the_link_and_no_browser(tmp_path, monkeypatch, fake_workspace, capsys):
    """Nobody but root can read its file: the browser would show an error (from WSL on Windows)."""
    opened = []
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cli.webbrowser, "open", opened.append)
    monkeypatch.setattr(cli.threading, "Timer", lambda *a: opened.append(a) or threading.Thread())
    monkeypatch.setattr(cli.FirmAEHTTPServer, "serve_forever", lambda self: None)
    assert cli.main(["--root", str(fake_workspace), "--port", "0"]) == 0
    out = capsys.readouterr().out
    assert "/?token=" in out and "yourself" in out
    assert not opened and not list(tmp_path.glob("firmae-panel-*"))


@pytest.mark.parametrize("failure", [lambda url: False, lambda url: 1 / 0])
def test_without_a_browser_the_printed_link_is_enough(monkeypatch, fake_workspace, capsys, failure):
    monkeypatch.setattr(cli.webbrowser, "open", failure)
    with second_panel(fake_workspace) as srv:
        cli.open_browser(srv, srv.login_url, None)
    out = capsys.readouterr().out
    assert "open the URL above" in out and srv.login_token not in out


STUB = """#!{python}
# instead of sudo and run.sh: cleans up for a moment when it is told to stop
import os, signal, sys, time
os.chdir({root!r})
def stop(number, frame):
    signal.signal(signal.SIGTERM, signal.SIG_DFL)      # a second signal would end the cleanup
    print("cleaning", flush=True)
    time.sleep(1)
    open("cleaned", "w").write("yes")
    raise SystemExit(143)
if "kill" in sys.argv:
    os.killpg(int(sys.argv[-1][1:]), signal.SIGTERM)
    raise SystemExit
signal.signal(signal.SIGTERM, stop)
open("started", "w").close()
print("started", flush=True)
time.sleep(30)
"""


@posix_only
@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGHUP", None)])
def test_the_end_of_the_panel_is_the_end_of_its_jobs(fake_workspace, repo_root, tmp_path, number):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for stub in (bin_dir / "sudo", fake_workspace / "run.sh"):
        stub.write_text(STUB.format(python=sys.executable, root=str(fake_workspace)))
        stub.chmod(0o755)
    env = dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]), PYTHONPATH=str(repo_root))
    panel = subprocess.Popen([sys.executable, "-m", "gui", "--root", str(fake_workspace), "--port", "0",
                              "--no-browser"], cwd=fake_workspace, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    try:
        for line in panel.stdout:
            if found := re.search(r"URL +: (http://127\.0\.0\.1:([0-9]+))(/\?token=\S+)?$", line):
                break
        base, port, path = found.groups()
        assert path, "no token in the address"

        class Panel:
            server_address = ("127.0.0.1", int(port))
        _, headers, page = get(Panel, path)
        cookie = headers["Set-Cookie"].split(";")[0]
        csrf = re.search(r'url=/#key=([0-9a-f]{64})"', page).group(1)
        status, answer = _http_json(base + "/api/jobs", "POST", {
            "runner": "local", "mode": "check", "brand": "dlink", "firmware": "dlink/DIR-868L.zip"},
            {"Cookie": cookie, "X-FirmAE-Token": csrf})
        assert status == 201, answer
        deadline = time.monotonic() + 10
        while not (fake_workspace / "started").exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert (fake_workspace / "started").exists()
        if number == signal.SIGHUP:
            panel.stdout.close()                    # the terminal is gone: nothing can be printed
        panel.send_signal(number)
        time.sleep(0.1)
        if number != signal.SIGINT:
            panel.send_signal(number)               # a second one does not cut the end short
        # meanwhile a browser is refused, instead of waiting for an answer for ever
        with pytest.raises(ConnectionRefusedError):
            get(Panel, "/")
        assert not (fake_workspace / "cleaned").exists()
        # 120: Python could not flush its last lines to the terminal that has gone
        assert panel.wait(20) == (120 if number == signal.SIGHUP else 0)
        assert (fake_workspace / "cleaned").read_text() == "yes"     # before the panel ended
    finally:
        if panel.poll() is None:
            panel.kill()
        panel.wait()
        panel.stdout.close()


def test_the_last_lines_reach_the_page_before_the_panel_ends(fake_workspace, monkeypatch):
    sent, original_follow, original_stream = threading.Event(), Job.follow, server.FirmAEHandler._stream_job_sse

    def slow(self, *args, **kw):
        result = original_follow(self, *args, **kw)
        if self.status != "running":
            time.sleep(0.2)
        return result

    def stream(self, *args):
        original_stream(self, *args)
        sent.set()

    def serve(self):
        threading.Thread(target=original_serve, args=(self,), daemon=True).start()
        job = self.jobs.get_job(self.jobs._spawn_job(
            kind="emulation", label="x", mode="check", runner="local", brand="auto", firmware_rel="x",
            cmd=[sys.executable, "-c", "import time; time.sleep(20)"], env_overrides={})["id"])
        threading.Thread(target=lambda: page.append(get(
            self, "/api/jobs/%s/stream?ticket=%s" % (job.id, job.ticket), Cookie=session_cookie(self))[2]),
            daemon=True).start()
        assert following.wait(10)
        self.shutdown()
        raise KeyboardInterrupt
    page, following, original_serve = [], threading.Event(), cli.FirmAEHTTPServer.serve_forever
    monkeypatch.setattr(Job, "follow", lambda self, *a, **kw: following.set() or slow(self, *a, **kw))
    monkeypatch.setattr(server.FirmAEHandler, "_stream_job_sse", stream)
    monkeypatch.setattr(cli.FirmAEHTTPServer, "serve_forever", serve)
    assert cli.main(["--root", str(fake_workspace), "--port", "0", "--no-browser"]) == 0
    assert sent.is_set()
    deadline = time.monotonic() + 5
    while not page and time.monotonic() < deadline:
        time.sleep(0.01)
    assert "Process exited" in page[0] and "event: done" in page[0]


def test_a_page_that_does_not_read_does_not_keep_the_panel(fake_workspace):
    with second_panel(fake_workspace) as srv:
        release = threading.Event()
        for _ in range(3):
            thread = threading.Thread(target=release.wait, args=(20,), daemon=True)
            thread.live_log_of = srv
            thread.start()
        start = time.monotonic()
        srv.finish_streams(0.2)
        assert time.monotonic() - start < 2         # for all of them, not for each
        release.set()


@posix_only
def test_nohup_is_respected(monkeypatch, fake_workspace):
    old = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        with second_panel(fake_workspace) as srv, cli.stop_signals(srv):
            assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
            with pytest.raises(KeyboardInterrupt):
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(1)
        assert signal.getsignal(signal.SIGTERM) == signal.SIG_DFL
    finally:
        signal.signal(signal.SIGHUP, old)


CONSOLE_PANEL = """
import ctypes, sys, threading, time
root, marks = sys.argv[1:]
sys.stdout = sys.stderr = open(marks + "/out", "w")
from gui import __main__ as cli
JOB = ("import os, sys, time\\nmarks = sys.argv[1]\\nprint('ready', flush=True)\\n"
       "while not os.path.exists(marks + '/stop'): time.sleep(.02)\\n"
       "time.sleep(.7); open(marks + '/cleaned', 'w').close()")

class Server(cli.FirmAEHTTPServer):
    def serve_forever(self):
        self.jobs._signal_group = lambda job, name: open(marks + "/stop", "w").close() or ""
        job = self.jobs.get_job(self.jobs._spawn_job(
            kind="emulation", label="x", mode="check", runner="local", brand="auto", firmware_rel="x",
            cmd=[sys.executable, "-c", JOB, marks], env_overrides={})["id"])
        while not any(line["text"] == "ready" for line in job.get_logs()):
            time.sleep(.02)
        kernel32, user32 = ctypes.WinDLL("kernel32"), ctypes.WinDLL("user32")
        kernel32.GetConsoleWindow.restype = ctypes.c_void_p
        user32.PostMessageW(ctypes.c_void_p(kernel32.GetConsoleWindow()), 0x10, None, None)      # WM_CLOSE
        super().serve_forever()
cli.FirmAEHTTPServer = Server
cli.main(["--root", root, "--port", "0", "--no-browser"])
"""


@pytest.mark.skipif(os.name != "nt", reason="Windows console")
def test_closing_the_console_window_lets_the_jobs_clean_up(fake_workspace, repo_root, tmp_path):
    hidden = subprocess.STARTUPINFO()
    hidden.dwFlags = subprocess.STARTF_USESHOWWINDOW
    marks = tmp_path / "marks"
    marks.mkdir()
    panel = subprocess.Popen([sys.executable, "-c", CONSOLE_PANEL, str(fake_workspace), str(marks)], cwd=repo_root,
                             creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=hidden)
    try:
        assert panel.wait(20) != 0                                  # ended by Windows, not by serve_forever
        assert (marks / "cleaned").exists(), (marks / "out").read_text()
    finally:
        panel.kill()
