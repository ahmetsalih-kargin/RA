"""analyses/fuzzer against a device that needs a login, stops answering, crashes or
sends hostile data. The device is an HTTP server on 127.0.0.1; no emulation."""

import contextlib
import hmac
import os
import re
import select
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent.parent
FUZZER = REPO / "analyses" / "fuzzer"
sys.path.insert(0, str(FUZZER))
pytest.importorskip("bs4")
pytest.importorskip("requests")
fuzzer = pytest.importorskip("fuzzer")
login = pytest.importorskip("login")

pytestmark = pytest.mark.linux

LOGIN_FORM = b"<script>location.replace('login.htm')</script>"


class Device:
    """An HTTP server; answer(request) -> (status, headers, body). `seen` has every request."""

    def __init__(self, answer):
        self.seen = []
        device = self

        class Handler(BaseHTTPRequestHandler):
            def handle_request(self):
                self.body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                device.seen.append(self)
                status, headers, body = answer(self)
                self.status = status
                self.send_response(status)
                for header in headers.items():
                    self.send_header(*header)
                if not {"Content-Length", "Transfer-Encoding"} & set(headers):
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = handle_request

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *args: None
        self.port = self.server.server_port
        self.host = "127.0.0.1:%d" % self.port
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def lines(self):
        return ["%s %s" % (r.command, r.path) for r in self.seen]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def device(monkeypatch):
    """device(answer, brand): start one and point the fuzzer to it."""
    started = []
    monkeypatch.setattr(fuzzer, "STATE", getattr(fuzzer, "StepState", dict)(), raising=False)
    monkeypatch.setattr(fuzzer, "TARGET", "127.0.0.1")
    monkeypatch.setattr(fuzzer, "SESSION", None)
    monkeypatch.setattr(fuzzer, "LOGIN_TYPE", "unknown")
    monkeypatch.setattr(login, "PRIVATE_KEY", "")
    monkeypatch.setattr(login, "FAILED_LOGINS", 0, raising=False)
    monkeypatch.setattr(login, "HNAP_PASSWORDS", list(getattr(login, "HNAP_PASSWORDS", [])), raising=False)
    monkeypatch.setattr(login, "CANCELLED", False, raising=False)
    monkeypatch.setattr(fuzzer.time, "sleep", lambda s, sleep=time.sleep: sleep(min(s, 0.01)))
    get_session = login.get_session

    def start(answer, brand="dlink"):
        d = Device(answer)
        started.append(d)
        monkeypatch.setattr(fuzzer, "BRAND", brand)
        # the login goes to port 80 of the target
        monkeypatch.setattr(login, "get_session", lambda brand, ip: get_session(brand, d.host))
        return d

    yield start
    for d in started:
        d.close()


# ---------------------------------------------------------------- HNAP login

class Hnap:
    """D-Link's login as the CGI of DIR-868L does it: a challenge, then an answer that proves
    the password. Every other action needs the cookie and a signature with the key of the
    cookie's session. That key is empty until the login succeeds. For a wrong signature
    the device sends the client to the page in its Referer (denial: "other port"; "page" if
    that is on the same port), with an answer that breaks off ("broken"), or says 401."""

    def __init__(self, password="", denial="page", failed="failed", success="success", result=b"<Result>OK</Result>"):
        self.password, self.denial, self.failed, self.success, self.result = password, denial, failed, success, result
        self.challenges, self.sessions, self.serial = {}, {}, 0
        self.logins, self.failures = 0, 0

    @staticmethod
    def md5(key, text):
        return hmac.new(key.encode(), text.encode(), "md5").hexdigest().upper()

    def answer(self, r):
        if r.command == "GET":
            return 200, {}, b"<script src='/info/Login.html'>"
        uid = re.search("uid=([^;]*)", r.headers["Cookie"] or "")
        uid = uid and uid.group(1)
        if r.path != "/HNAP1/":
            return (200 if self.sessions.get(uid) else 401), {}, b"form"
        if "<Action>request</Action>" in r.body:
            self.serial += 1
            self.challenges["c%d" % self.serial] = self.md5("PUB%d" % self.serial + str(self.password), "CHAL")
            return 200, {}, (b"<LoginResult>OK</LoginResult><Challenge>CHAL</Challenge>"
                             b"<Cookie>c%d</Cookie><PublicKey>PUB%d</PublicKey>" % (self.serial, self.serial))
        if "<Action>login</Action>" in r.body:
            key = self.challenges[uid]
            if self.password is not None and self.md5(key, "CHAL") in r.body:
                self.sessions[uid] = key
                self.logins += 1
                return 200, {}, b"<LoginResult>%s</LoginResult>" % self.success.encode()
            self.failures += 1
            return 200, {}, b"<LoginResult>%s</LoginResult>" % self.failed.encode() if self.failed else b""
        if not r.headers["HNAP_AUTH"]:
            return 401, {}, b"denied"
        mac, stamp = r.headers["HNAP_AUTH"].split(" ")
        if uid and mac == self.md5(self.sessions.setdefault(uid, ""), stamp + r.headers["SOAPAction"]):
            return 200, {}, self.result
        if self.denial == "401":
            return 401, {}, b"denied"
        location = "/info/Login.html" if self.denial == "page" else r.headers["Referer"]
        return 301, {"Location": location, **(BROKEN if self.denial == "broken" else {})}, b""


# a reply that ends before its first chunk
BROKEN = {"Transfer-Encoding": "chunked"}
DENIALS = pytest.mark.parametrize("denial", ["page", "other port", "broken", "401"])


def signed(d, hnap):
    """The answers that the HNAP actions with a signature got, in order."""
    return ["OK" if r.status == 200 else r.status for r in d.seen
            if r.path == "/HNAP1/" and r.headers["HNAP_AUTH"] and "<Action>" not in r.body]


@DENIALS
@pytest.mark.parametrize("password,failures", [("", 0), ("admin", 1)])
def test_requests_after_the_hnap_login_are_authenticated(device, capsys, denial, password, failures):
    hnap = Hnap(password, denial)
    d = device(hnap.answer)
    assert fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX", "<x/>") == (b"denied", 401)
    for action in ("SetX", "SetY"):
        reply = fuzzer.send_hnap_dummy(d.port, "/HNAP1/" + action, "<x/>", need_login=True)
        assert reply == (b"<Result>OK</Result>", 200)
    # a form of the same device uses the session, too
    assert fuzzer.send_http_dummy(d.port, "/a.cgi", "post", params={"a": "1"}, need_login=True) == (b"form", 200)
    assert (hnap.logins, hnap.failures) == (1, failures)
    # the password that worked is the first one of the next login
    fuzzer.SESSION = None
    assert fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX", "<x/>", need_login=True)[1] == 200
    assert (hnap.logins, hnap.failures) == (2, failures)
    assert signed(d, hnap) == ["OK"] * 3 and "[-]" not in capsys.readouterr().out


@DENIALS
@pytest.mark.parametrize("failed", ["failed", "FAILED", "", "<b>\n?"])
def test_an_unknown_hnap_password_leaves_the_empty_key(device, capsys, denial, failed):
    """How HEAD tested DIR-868L. A device can lock its login, so the attempts are few."""
    hnap = Hnap(None, denial, failed)
    d = device(hnap.answer)
    for _ in range(10):
        fuzzer.SESSION = None          # as probe_port() does after an answer that is not OK
        assert fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX", "<x/>", need_login=True) == (b"<Result>OK</Result>", 200)
    assert hnap.failures == 6 and hnap.serial == 6 + 7       # then only a new cookie
    lines = [l for l in capsys.readouterr().out.splitlines() if l.startswith("[-]")]
    assert len(lines) == 1 and lines[0].startswith("[-] HNAP login failed with every default password (LoginResult [")


@pytest.mark.parametrize("failed", ["REBOOT", "LOCKUP", "Account_Locked"])
def test_a_locked_hnap_login_is_left_alone(device, capsys, failed):
    hnap = Hnap(None, failed=failed)
    d = device(hnap.answer)
    for _ in range(3):
        fuzzer.SESSION = None
        assert fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX", "<x/>", need_login=True)[1] == 200
    assert hnap.failures == 1
    assert capsys.readouterr().out.count("[-] HNAP login is locked") == 1


@DENIALS
def test_an_expired_session_logs_in_again_once(device, denial):
    hnap = Hnap(denial=denial)
    d = device(hnap.answer)
    assert fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX", need_login=True)[1] == 200
    hnap.sessions.clear()
    assert fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX", need_login=True) == (b"<Result>OK</Result>", 200)
    assert hnap.logins == 2
    assert signed(d, hnap) == ["OK", 401 if denial == "401" else 301, "OK"]


@DENIALS
def test_a_device_that_refuses_every_signature_is_told_once(device, capsys, denial):
    """Not a success, no endless logins, and the port is not given up."""
    hnap = Hnap(denial=denial)
    d = device(lambda r: (hnap.sessions.clear() if "<Action>" not in r.body else None, hnap.answer(r))[1])
    fuzzer.STATE.answered.add(d.port)
    for _ in range(8):
        assert fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX", need_login=True)[1] == 401
        assert not fuzzer.gone(d.port) and fuzzer.STATE.failures[d.port] == 0
    assert hnap.logins == 1 + 7 and len(signed(d, hnap)) == 1 + 2 * 7
    out = capsys.readouterr().out
    if denial == "broken":
        assert out.count("[-] broken answer from /HNAP1/SetX: status 301, ChunkedEncodingError(") == 15
    assert out.count("still asks for a login") == 1


@pytest.mark.parametrize("status,told", [(200, 503), (404, 404), (500, 500)])
@pytest.mark.parametrize("cut", [{"Transfer-Encoding": "chunked"}, {"Content-Length": "100"}, {"Content-Encoding": "gzip"}],
                         ids=["chunk", "length", "gzip"])
def test_a_broken_answer_is_still_an_answer(device, capsys, status, told, cut):
    body = b"<Result>OK</Result>"
    d = device(lambda r: (status, cut, b"%x\r\n%s\r\n" % (len(body), body) if "Transfer-Encoding" in cut else body))
    fuzzer.STATE.answered.add(d.port)
    for _ in range(fuzzer.MAX_FAILURES + 1):
        assert fuzzer.send_http_dummy(d.port, "/a.cgi", "get")[1] == told
        reply = fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX")
        assert reply == (body if "Transfer-Encoding" in cut else b"", told)
        assert not fuzzer.gone(d.port) and fuzzer.STATE.failures[d.port] == 0
    out = capsys.readouterr().out
    assert out.count("[-] broken answer from /a.cgi: status %d, " % status) == 6 and "waiting" not in out


def test_hnap_login_reply_without_the_expected_tags(device):
    """Was a TypeError: the whole page became the key, longer than a hash block."""
    page = b"<html>/info/Login.html " + b"x" * 200
    d = device(lambda r: (200 if r.command == "GET" or "Login" in r.headers["SOAPAction"] else 401, {}, page))
    assert fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX", need_login=True) == (page, 401)


@pytest.mark.parametrize("key", ["", "k", "Jefe", "x" * 64, "x" * 65])
def test_hmac_md5_is_the_standard_one(key):
    assert login.hmac_md5(key, "text").hexdigest() == hmac.new(key.encode(), b"text", "md5").hexdigest()


# ---------------------------------------------------------------- failed logins

@pytest.mark.parametrize("session", ["new", "kept"])
def test_a_failed_login_is_not_repeated_without_end(device, monkeypatch, session):
    d = device(lambda r: (200, {}, LOGIN_FORM), "trendnet")
    if session == "kept":
        monkeypatch.setattr(fuzzer, "SESSION", login.requests.Session())
        monkeypatch.setattr(fuzzer, "LOGIN_TYPE", "trendnet_ccp")
    assert fuzzer.send_http_dummy(d.port, "/a.cgi", "post", params={"a": "1"}, need_login=True) == (LOGIN_FORM, 401)
    one_try = ["GET /", "POST /login.ccp", "POST /a.cgi"]
    assert d.lines() == (["POST /a.cgi"] if session == "kept" else []) + one_try


@pytest.mark.parametrize("brand,start,reply", [
    ("netgear", (401, b""), (401, b"")),                                         # another password
    ("belkin", (200, b"setup_top.htm"), (200, b"leave this field blank")),
    ("trendnet", (200, LOGIN_FORM), (200, LOGIN_FORM)),
    ("dlink", (200, b"log_pass"), (200, b"user_page.asp")),
    ("asus", (200, b"some page"), (401, b"")),                                   # a login that we do not know
])
def test_a_refused_login_is_told_once(device, capsys, brand, start, reply):
    d = device(lambda r: (lambda status, body: (status, {}, body))(*(start if r.path == "/" else reply)), brand)
    assert fuzzer.send_http_dummy(d.port, "/a.cgi", "post", params={"a": "1"})[1] == 401
    assert "[-]" not in capsys.readouterr().out
    for _ in range(3):
        assert fuzzer.send_http_dummy(d.port, "/a.cgi", "post", params={"a": "1"}, need_login=True)[1] == 401
    out = capsys.readouterr().out
    assert out.count("[-]") == 1 and "[-] /a.cgi still asks for a login after ours (login type " in out


def test_a_start_page_without_an_answer_does_not_end_the_login_for_the_whole_step(device, monkeypatch):
    d = device(lambda r: (200 if r.headers["Authorization"] else 401, {}, b""), "netgear")
    types = ["connction error"]
    monkeypatch.setattr(login, "check_login_type", lambda ip, check=login.check_login_type: types.pop() if types else check(ip))
    assert [fuzzer.send_http_dummy(d.port, "/a.cgi", "post", need_login=True)[1] for _ in range(3)] == [401, 200, 200]


@pytest.mark.parametrize("brand", ["", "acme"])
@pytest.mark.parametrize("page,status", [(b"", 401), (b"log_pass", 200), (b"/info/Login.html", 200)])
def test_an_unknown_brand_is_no_error(device, brand, page, status):
    d = device(lambda r: (status if r.path == "/" else 401, {}, page), brand)
    assert fuzzer.send_http_dummy(d.port, "/a.cgi", "post", need_login=True)[1] == 401


def test_a_login_without_an_answer_is_no_error(device, monkeypatch):
    d = device(lambda r: (200, {}, b"setup_top.htm"), "belkin")
    request = login.request

    def broken(method, url, *args, **kwargs):
        if "login.cgi" in url:
            raise login.requests.ConnectionError("reset")
        return request(method, url, *args, **kwargs)

    monkeypatch.setattr(login, "request", broken)
    assert fuzzer.send_http_dummy(d.port, "/a.cgi", "post", need_login=True) == (b"", 503)


# ---------------------------------------------------------------- what is sent

def test_forms_are_sent_as_forms(device):
    d = device(lambda r: (200, {}, b"fine"))
    fuzzer.send_http_dummy(d.port, "/a.cgi", "post", params={"a": "1 2", "b": "&"})
    fuzzer.send_http_dummy(d.port, "/a.cgi", "get", params={"a": "1"})
    post, get = d.seen
    assert (post.headers["Content-Type"], post.body) == ("application/x-www-form-urlencoded", "a=1+2&b=%26")
    assert (get.headers["Content-Type"], get.path, get.body) == (None, "/a.cgi?a=1", "")


def test_a_cookie_of_one_request_is_not_sent_with_the_next(device):
    d = device(lambda r: (200, {}, b"fine"))
    fuzzer.send_http_dummy(d.port, "/", "get", headers={"Cookie": "i:d34d1"})
    fuzzer.send_http_dummy(d.port, "/", "get")
    assert [r.headers["Cookie"] for r in d.seen] == ["i:d34d1", None]


def test_payloads_leave_the_other_parameters_alone(device, monkeypatch):
    d = device(lambda r: (200, {}, b"fine"))
    monkeypatch.setattr(fuzzer, "PAYLOAD_LIST", [";a;"])
    params = {"host": "h", "dns": "1"}
    for key in params:
        fuzzer.fuzz(["action", d.port, "post", "/a.cgi", params, key, False])
    assert [r.body for r in d.seen] == ["host=%3Ba%3B&dns=1", "host=h&dns=%3Ba%3B"]
    assert params == {"host": "h", "dns": "1"}


@pytest.mark.parametrize("status,ok", [(200, 1), (404, 0), (500, 0), (None, 0)])
def test_ok_needs_an_answer_that_says_so(device, monkeypatch, capsys, status, ok):
    d = device(lambda r: (status, {}, b"page"))
    if status is None:
        d.server.server_close()
    monkeypatch.setattr(fuzzer, "PAYLOAD_LIST", [";a;"])
    fuzzer.fuzz(["action", d.port, "post", "/a.cgi", {"a": "1"}, "a", False])
    out = capsys.readouterr().out
    assert out.count("[+] ok") == ok and out.count("[-] response error") == 1 - ok


def test_hnap_template_with_braces(device, monkeypatch, capsys):
    d = device(lambda r: (200, {}, b"<R>OK</R>"))
    monkeypatch.setattr(fuzzer, "PAYLOAD_LIST", [";a;"])
    fuzzer.fuzz(["hnap_data", d.port, "/HNAP1/SetX", "<a>{x}{0}{{}}</a><b>{payload}</b>", False])
    assert d.seen[0].body == "<a>{x}{0}{{}}</a><b>;a;</b>"
    assert "[+] ok" in capsys.readouterr().out


@pytest.mark.parametrize("mode,value", [("ci", "d34d%d"), ("bof", None)])
def test_one_hnap_request_per_empty_element(monkeypatch, mode, value):
    monkeypatch.setattr(fuzzer, "MODE", mode)
    monkeypatch.setattr(fuzzer, "key_value_map", {"Mode": "on"})
    template = "<s:Body><Set><Mode></Mode><IPAddress></IPAddress><X></X></Set>"
    monkeypatch.setattr(fuzzer, "TARGET", "192.0.2.1")
    # "></" also ends a closing tag that another one follows
    fixed = ["on", "192.0.2.1", "default", "default"]
    names = ["Mode", "IPAddress", "X", "/X"]
    count = len(template.split("></")) - 1
    requests = list(fuzzer.get_hnap_reqs(template, 7))
    assert len(requests) == count
    for n, data in enumerate(requests):
        for i in range(count):
            probe = value % (7 + n) if value else fuzzer.makebuf(7 + n)
            assert "<%s>%s</" % (names[i], probe if i == n else fixed[i]) in data


def test_the_firmware_upgrade_page_is_skipped(device, monkeypatch):
    d = device(lambda r: (200, {}, b"fine"))
    monkeypatch.setattr(fuzzer, "MODE", "ci")
    monkeypatch.setattr(fuzzer, "send_http_dummy", lambda **kw: d.seen.append(kw["uri"]) or (b"", 200))
    fuzzer.send_dummy([{"port": "80"}], {"uri": [], "param": [], "header": []}, {}, [],
                      {"/fwupgrade.ccp": [["post", {"file": "1"}]], "/a.ccp": [["post", {"a": "1"}]]})
    assert d.seen == ["/a.ccp", "/"]


def probed(d, monkeypatch, hnap_map, action_map):
    """The probes that probe_port() records for the web port of a device"""
    monkeypatch.setattr(fuzzer, "MODE", "ci")
    monkeypatch.setattr(fuzzer, "WEB_PORTS", [d.port])
    probes = []
    fuzzer.probe_port(d.port, probes, {"uri": [], "param": [], "header": []}, hnap_map, [], action_map)
    return probes


def test_forms_are_probed_again_with_a_login(device, monkeypatch):
    d = device(lambda r: (200 if r.headers["Authorization"] else 401, {}, b""), "netgear")
    params = {"host": "h", "dns": "1"}
    forms = {"/login.ccp": [["post", {"a": "1"}]], "/b.cgi": [["get", {"nextPage": "time.htm"}]], "/a.cgi": [["post", params]]}
    assert probed(d, monkeypatch, {}, forms) == [
        ["action", d.port, "post", "/a.cgi", {"host": "h", "dns": "1"}, "host", True],
        ["action", d.port, "post", "/a.cgi", {"host": "h", "dns": "1"}, "dns", True], ["cookie", d.port, "i:"]]
    first, second = "host=d34d0&dns=1", "host=h&dns=d34d1"
    # GET /: the login looks for its type, then the probe of the cookie
    assert [(r.command + " " + r.path, r.body, r.status, r.headers["Cookie"]) for r in d.seen] == [
        ("POST /a.cgi", first, 401, None), ("GET /", "", 401, None), ("POST /a.cgi", first, 200, None),
        ("POST /a.cgi", second, 401, None), ("POST /a.cgi", second, 200, None), ("GET /", "", 401, "i:d34d2")]


def test_hnap_actions_are_probed_again_with_a_login(device, monkeypatch):
    d = device(Hnap().answer)
    template = "<Set><Name></Name><IPAddress></IPAddress>"
    probes = probed(d, monkeypatch, {"/HNAP1/Reboot": template, "/HNAP1/SetX": template}, {})
    data = ["<Set><Name>%s</Name><IPAddress>127.0.0.1</IPAddress>", "<Set><Name>default</Name><IPAddress>%s</IPAddress>"]
    assert probes == [["hnap_header", d.port, "/HNAP1/SetX"],
                      ["hnap_data", d.port, "/HNAP1/SetX", data[0] % "{payload}", True],
                      ["hnap_data", d.port, "/HNAP1/SetX", data[1] % "{payload}", True], ["cookie", d.port, "i:"]]
    url = '"http://purenetworks.com/HNAP1/SetX%s"'
    assert [(r.headers["SOAPAction"], r.body, r.status) for r in d.seen if r.path == "/HNAP1/" and "<Action>" not in r.body] == [
        (url % "/d34d0", "", 401), (url % "", data[0] % "d34d1", 401), (url % "", data[0] % "d34d1", 200),
        (url % "", data[1] % "d34d2", 401), (url % "", data[1] % "d34d2", 200)]


# ---------------------------------------------------------------- limits of a reply

@pytest.mark.parametrize("redirect", [False, True])
def test_a_reply_is_read_up_to_a_limit(device, redirect):
    size = 3 << 20
    d = device(lambda r: (302 if redirect else 200, {"Location": "http://127.0.0.2:9/"} if redirect else {}, b"x" * size))
    r = login.request("get", "http://%s/" % d.host)
    assert len(r.content) == 1 << 20 and r.status_code == (302 if redirect else 200)


def test_login_requests_have_a_timeout(monkeypatch):
    monkeypatch.setattr(login, "TIMEOUT", 0.2, raising=False)
    with socket.create_server(("127.0.0.1", 0)) as silent:
        timer = threading.Timer(3, silent.close)          # an old login.py waits for ever
        timer.start()
        connections = []
        threading.Thread(target=lambda: [connections.append(silent.accept()), time.sleep(3), connections.clear()],
                         daemon=True).start()
        start = time.monotonic()
        assert login.check_login_type("127.0.0.1:%d" % silent.getsockname()[1]) == "connction error"
        assert time.monotonic() - start < 2
        timer.cancel()


@pytest.fixture
def drip(monkeypatch):
    """drip(start): a port that answers with `start` and then a byte every 50 ms, for 4 s"""
    servers = []

    def start(start_of_reply):
        server = socket.create_server(("127.0.0.1", 0))
        servers.append(server)

        def serve():
            end = time.monotonic() + 4
            with contextlib.suppress(OSError):
                while True:
                    c = server.accept()[0]
                    with c, contextlib.suppress(OSError):
                        c.recv(10000)
                        c.sendall(start_of_reply)
                        while time.monotonic() < end:
                            threading.Event().wait(0.05)
                            c.sendall(b"x")

        threading.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1]

    yield start
    for server in servers:
        server.close()


BODY_DRIPS = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"
HEADER_DRIPS = b"HTTP/1.1 200 OK\r\nX: "


@pytest.mark.parametrize("start", [BODY_DRIPS, HEADER_DRIPS], ids=["body", "header"])
def test_a_reply_that_never_ends_is_given_up(device, drip, monkeypatch, start):
    """TIMEOUT alone starts again with every byte."""
    device(None)
    monkeypatch.setattr(login, "MAX_TIME", 0.5, raising=False)
    port = drip(start)
    begin = time.monotonic()
    assert fuzzer.send_http_dummy(port, "/", "get") == (b"", 503)
    assert fuzzer.send_hnap_dummy(port, "/HNAP1/SetX") == (b"", 503)
    assert time.monotonic() - begin < 3
    assert signal.getitimer(signal.ITIMER_REAL) == (0, 0) and signal.getsignal(signal.SIGALRM) == signal.SIG_DFL


@pytest.mark.parametrize("need_login", [False, True])
def test_sigterm_ends_a_running_request(device, drip, monkeypatch, need_login):
    """`timeout` kills the step 60 s later; a login alone is up to four requests."""
    device(None)
    port = drip(BODY_DRIPS)
    get_session = login.get_session
    monkeypatch.setattr(login, "get_session", lambda brand, ip: get_session(brand, "127.0.0.1:%d" % port))
    previous = signal.signal(signal.SIGTERM, fuzzer.stop)
    timer = threading.Timer(0.3, os.kill, (os.getpid(), signal.SIGTERM))
    timer.start()
    try:
        begin = time.monotonic()
        assert fuzzer.send_http_dummy(port, "/", "get", need_login=need_login) == (b"", 503)
        assert time.monotonic() - begin < 2
        assert fuzzer.send_packet(port, "x") == b"" and not fuzzer.answers(port)      # refused at once
        assert time.monotonic() - begin < 2 and fuzzer.gone(port)
    finally:
        timer.join()
        signal.signal(signal.SIGTERM, previous)


@pytest.mark.parametrize("signum", [signal.SIGALRM, signal.SIGTERM])
def test_a_signal_waits_until_a_lock_is_free_again(device, signum):
    """An exception inside the queue of urllib3's connection pool can leave it locked."""
    device(None)
    steps = []

    def locked():
        os.kill(os.getpid(), signum)
        select.select([], [], [], 0.05)
        steps.append("unlocked")

    # as if it were a function of that module
    locked = type(locked)(locked.__code__, dict(globals(), __name__="queue"), "locked", None, locked.__closure__)
    previous = signal.signal(signal.SIGTERM, fuzzer.stop)
    try:
        begin = time.monotonic()
        with pytest.raises(TimeoutError), login.time_limit():
            locked()
            select.select([], [], [], 5)
        assert steps == ["unlocked"] and time.monotonic() - begin < 1
    finally:
        signal.signal(signal.SIGTERM, previous)


def test_no_proxy_and_no_netrc_of_the_user(device, monkeypatch, tmp_path):
    proxy = device(lambda r: (200, {}, b"proxy"))
    d = device(lambda r: (200, {}, b"fine"))
    (tmp_path / "netrc").write_text("default login me password secret\n")
    monkeypatch.setenv("NETRC", str(tmp_path / "netrc"))
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://" + proxy.host)
    assert fuzzer.send_http_dummy(d.port, "/a", "post", params={"a": "1"}) == (b"fine", 200)
    assert fuzzer.send_hnap_dummy(d.port, "/HNAP1/SetX", need_login=True) == (b"fine", 200)
    assert proxy.seen == [] and not [r for r in d.seen if r.headers["Authorization"]]


def test_a_reply_that_cannot_be_encoded_is_no_error(device):
    d = device(lambda r: (200, {"Content-Type": "text/html; charset=unicode_escape"}, b"\\ud800"))
    assert fuzzer.send_http_dummy(d.port, "/", "get") == (b"", 503)


# ---------------------------------------------------------------- a whole step

class Step:
    """main() of a step whose firmware has one CGI with `params` parameters."""

    def __init__(self, tmp_path, monkeypatch, device):
        self.monkeypatch, self.device, self.tmp_path = monkeypatch, device, tmp_path
        self.log = tmp_path / "analysis_log"
        self.log.mkdir()
        self.serial = tmp_path / "qemu.final.serial.log"
        self.serial.write_text("[    1.000000] boot\n")
        self.packets = []
        monkeypatch.setattr(fuzzer, "WORK_DIR", str(tmp_path))
        monkeypatch.setattr(fuzzer, "LOG_DIR", str(self.log))
        monkeypatch.setattr(fuzzer, "extract_image", lambda: None)
        monkeypatch.setattr(fuzzer, "clear_image", lambda: None)
        monkeypatch.setattr(fuzzer, "PAYLOAD_LIST", [])
        monkeypatch.setattr(fuzzer, "RESTART_WAIT", 0.3, raising=False)
        monkeypatch.setattr(fuzzer, "fuzz", lambda info: None)
        send = fuzzer.send_packet
        monkeypatch.setattr(fuzzer, "send_packet", lambda port, packet: (self.packets.append((port, packet)), send(port, packet)))

    def run(self, *ports, params=30, mode="ci", states=()):
        self.monkeypatch.setattr(fuzzer, "MODE", mode)
        self.monkeypatch.setattr(fuzzer, "get_information", lambda: (
            {"uri": ["/a.cgi"], "param": ["p%d=" % i for i in range(params)], "header": []}, {}, [], {}))
        states = list(states) + ["open"] * (len(ports) - len(states))
        (self.log / "nmap_log.txt").write_text("<nmaprun><host><ports>%s</ports></host></nmaprun>" % "".join(
            '<port portid="%d"><state state="%s"/></port>' % p for p in zip(ports, states)))
        return fuzzer.main() or 0       # sys.exit(None) is 0


@pytest.fixture
def step(tmp_path, monkeypatch, device):
    return Step(tmp_path, monkeypatch, device)


def closed_port():
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def test_a_step_that_tested_everything_ends_with_0(step, device):
    d = device(lambda r: (200, {}, b"fine"))
    assert step.run(d.port, params=7) == 0
    assert len(d.seen) == 7


def test_a_target_that_is_gone_ends_the_step(step, capsys):
    ports = closed_port(), closed_port()
    assert step.run(*ports) == 50
    out = capsys.readouterr().out
    assert [port for port, _ in step.packets] == [ports[0]] * 5        # not all, not the second port
    assert "port %d does not answer any more" % ports[0] in out and "the target is gone" in out


def test_other_ports_are_still_tested(step, device):
    d = device(lambda r: (200, {}, b"fine"))
    assert step.run(closed_port(), d.port, params=8) == 50             # incomplete
    assert len(d.seen) == 8


def test_a_port_that_never_answered_does_not_count_as_a_failure(step, device, capsys):
    d = device(lambda r: (200, {}, b"fine"))
    assert step.run(closed_port(), d.port, params=8, states=["filtered"]) == 0
    assert len(d.seen) == 8 and "never answered" in capsys.readouterr().out


def test_a_server_that_is_restarted_does_not_end_the_step(step, device, monkeypatch):
    monkeypatch.setattr(fuzzer, "RESTART_WAIT", 20, raising=False)
    port = closed_port()
    answered = []

    def restart():
        with socket.create_server(("127.0.0.1", port)) as s:
            s.settimeout(5)
            while len(answered) < 26:          # the check of the port and 25 probes
                with s.accept()[0] as c:
                    c.settimeout(5)
                    answered.append(c.recv(1000))
                    c.sendall(b"HTTP/1.0 200 OK\r\n\r\n")

    timer = threading.Timer(0.5, restart)
    timer.start()
    assert step.run(port, params=30) == 0
    timer.join(10)
    assert len(step.packets) == 30 and len([a for a in answered if a.startswith(b"POST /a.cgi")]) == 25


def test_a_web_server_that_takes_connections_but_never_answers_is_gone(device, monkeypatch, step):
    monkeypatch.setattr(login, "TIMEOUT", 0.05, raising=False)
    with socket.create_server(("127.0.0.1", 0), backlog=100) as silent:
        port = silent.getsockname()[1]
        monkeypatch.setattr(fuzzer, "WEB_PORTS", [port], raising=False)
        monkeypatch.setattr(fuzzer, "answers", lambda p: False, raising=False)
        for _ in range(5):
            assert not fuzzer.gone(port)
            assert fuzzer.send_http_dummy(port, "/a.cgi", "get") == (b"", 503)
        fuzzer.STATE.answered.add(port)
        assert fuzzer.gone(port)


@pytest.mark.parametrize("report", [None, "<nmaprun><host>"])
def test_a_missing_or_truncated_nmap_report_is_an_error(step, device, monkeypatch, report):
    monkeypatch.setattr(fuzzer, "get_open_port", lambda get=fuzzer.get_open_port: (
        (step.log / "nmap_log.txt").write_text(report) if report else (step.log / "nmap_log.txt").unlink(), get())[1])
    assert step.run() == 1
    assert step.packets == []


def test_no_open_port_at_all_is_not_a_success(step):
    assert step.run() == 50


# ---------------------------------------------------------------- findings of each step

MARKER = "[ANALYZE] [PID: 77 (sh)]: sh -c ping d34d3 -c 1\n"


def test_markers_from_before_the_step_are_not_findings(step, device, capsys):
    d = device(lambda r: (200, {}, b"fine"))
    step.serial.write_text(MARKER)
    step.run(d.port)
    assert "[+]" not in capsys.readouterr().out


def test_a_marker_of_this_step_is_a_finding(step, device, capsys):
    def answer(r):
        if "d34d3" in r.body:
            with step.serial.open("a") as f:
                f.write("\n" + MARKER)
        return 200, {}, b"fine"

    d = device(answer)
    step.serial.write_text(MARKER.replace("d34d3", "d34d4"))
    step.run(d.port, params=8)
    assert [l for l in capsys.readouterr().out.splitlines() if l.startswith("[+]")] == [
        "[+] ['soap_param', %d, '/a.cgi', 'p3=']" % d.port]


def marking(step, *numbers):
    """The device's answer(): the probes d34d<number> reach a command line."""
    def answer(r):
        for n in numbers:
            if r.body.endswith("=d34d%d" % n):
                with step.serial.open("a") as f:
                    f.write(MARKER.replace("d34d3", "d34d%d" % n))
        return 200, {}, b"fine"
    return answer


def test_all_findings_are_printed_before_the_first_payload(step, device, monkeypatch, capsys):
    """The first payload can take the guest off the network, and the step is killed then."""
    printed = []
    monkeypatch.setattr(fuzzer, "fuzz", lambda info: printed.append(capsys.readouterr().out))
    d = device(marking(step, 2, 5))
    assert step.run(d.port, params=8) == 0
    assert len(printed) == 2 and printed[0].count("[+] ['soap_param'") == 2 and "[+]" not in printed[1]
    assert "[*] payloads for ['soap_param', %d, '/a.cgi', 'p5=']" % d.port in printed[1]


@pytest.mark.parametrize("mode", ["ci", "bof"])
def test_a_finding_is_printed_once_and_soon(step, device, monkeypatch, capsys, mode):
    monkeypatch.setattr(fuzzer, "REPORT_INTERVAL", 0, raising=False)

    def crash(r):
        if "aaaaaaa3" in r.body:
            with step.serial.open("a") as f:
                f.write(MIPS_CRASH.format("httpd", "61616161"))
        return 200, {}, b"fine"

    d = device(marking(step, 3) if mode == "ci" else crash)
    assert step.run(d.port, params=8, mode=mode) == 0
    out = capsys.readouterr().out
    assert out.count("[+]") == 1 and out.index("[+]") < out.index("param signature 6")


@pytest.mark.parametrize("limit,wait", [
    ("120", 90), ("121", 91), ("340", 310), ("0150", 120), ("999999", 999969),
    ("", 120), ("119", 120), ("0", 120), ("-300", 120), ("300.5", 120), ("5m", 120), ("\u0663\u0660\u0660", 120),
    ("9" * 5000, 120),
])
def test_the_wait_for_the_guest_follows_the_limit_of_run_mode(limit, wait):
    assert fuzzer.guest_wait(limit) == wait


class Clock:
    """The time module of the fuzzer, without waiting."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


FUZZ = fuzzer.fuzz


@pytest.fixture
def away(step, monkeypatch):
    """away(limit, seconds, leaves, ports): a step with 10 probes for each port and a finding
    on the first two. The guest leaves the network for `seconds` after `leaves` requests.
    -> exit code, how long after that the step ended, requests that were answered"""
    def run(limit, seconds, leaves, ports):
        clock, answered, left = Clock(), [], []

        def reach(port):
            if len(answered) == leaves and not left:
                left.append(clock.now)
            if left and clock.now - left[0] < seconds:
                # connect() times out while the link address is still known, then nobody answers ARP
                clock.now += 10 if clock.now - left[0] < 30 else 3
                return False
            answered.append(port)
            return True

        def send(port, packet):
            for marker in ("=d34d3 ", "=d34d13 "):
                if marker in packet:
                    with step.serial.open("a") as f:
                        f.write(MARKER.replace("d34d3 ", marker[1:]))
            fuzzer.note_answer(port, reach(port))

        monkeypatch.setattr(fuzzer, "time", clock)
        monkeypatch.setattr(fuzzer, "STATE", fuzzer.StepState())
        monkeypatch.setattr(fuzzer, "send_packet", send)
        monkeypatch.setattr(fuzzer, "answers", reach)
        monkeypatch.setattr(fuzzer, "RESTART_WAIT", fuzzer.guest_wait(str(limit)))
        monkeypatch.setattr(fuzzer, "PAYLOAD_LIST", [";a;"] * 20)
        monkeypatch.setattr(fuzzer, "preprocess", lambda: None)
        monkeypatch.setattr(fuzzer, "fuzz", FUZZ)
        code = step.run(*range(8001, 8001 + ports), params=10)
        return code, clock.now - left[0], len(answered)
    return run


@pytest.mark.parametrize("ports", [2, 7])
@pytest.mark.parametrize("phase", ["probes", "payloads"])
def test_the_step_ends_before_run_mode_kills_the_tools(away, capsys, ports, phase):
    """Also with a finding on another port: its payloads would wait for the guest again."""
    leaves = 15 if phase == "probes" else 10 * ports + 5
    for limit in range(120, 361, 10):
        code, seconds, answered = away(limit, 10000, leaves, ports)
        assert (code, answered) == (50, leaves)
        assert limit - 40 < seconds < limit
        assert capsys.readouterr().out.count("waiting up to") == 1


@pytest.mark.parametrize("limit", [120, 200, 300, 360])
def test_a_guest_that_returns_shortly_before_the_limit_is_tested_further(away, limit):
    code, seconds, answered = away(limit, limit - 40, 15, 2)
    # all but the five requests without an answer: 20 probes, 40 payloads and the check of the port
    assert (code, answered) == (0, 20 + 40 + 1 - 5)


# how the FirmAE kernels log a crash (WNAP320 and DIR-868L, shortened; %s: a register)
MIPS_CRASH = """do_page_fault(): sending SIGSEGV to {0} for invalid read access from 00000004
[   21.967937] potentially unexpected fatal signal 11.
[   21.968077] CPU: 0 PID: 452 Comm: {0} Not tainted 4.1.17+ #17
[   21.968389] $ 0   : 00000000 00000001 00000004 00000000
[   21.969158] $16   : 7fc42f30 {1} 7fd7b914 ffffffff
[   21.970156] epc   : 777d87d0 0x777d87d0
[   21.970267] ra    : 00416804 0x416804
[   21.970576] BadVA : 00000004
"""
ARM_CRASH = """[   42.469903] {0}: unhandled page fault (11) at 0x50572068, code 0x005
[   42.481619] potentially unexpected fatal signal 11.
[   42.481776] CPU: 0 PID: 18629 Comm: {0} Tainted: G        W       4.1.17+ #18
[   42.482352] pc : [<0002b54c>]    lr : [<{1}>]    psr: 20000010
[   42.482717] r7 : 74732041  r6 : 50572067  r5 : 0004872c  r4 : 00000000
"""


@pytest.mark.parametrize("crash", [MIPS_CRASH, ARM_CRASH])
@pytest.mark.parametrize("register,confirmed", [
    ("61616161", True), ("61616133", True), ("33616161", True),        # "aaaa", "aaa3" in both byte orders
    ("61616139", False), ("7fc42db0", False), ("00000061", False),
])
def test_bof_reports_a_crash_with_bytes_of_the_probe(step, device, capsys, crash, register, confirmed):
    def answer(r):
        if "aaaaaaa3" in r.body:
            with step.serial.open("a") as f:
                f.write(crash.format("httpd", register))
        return 200, {}, b"fine"

    d = device(answer)
    step.serial.write_text(MARKER + crash.format("hostapd", "61616161"))      # before the step
    assert step.run(d.port, params=8, mode="bof") == 0
    out = capsys.readouterr().out.splitlines()
    findings = [l for l in out if l.startswith("[+]")]
    if confirmed:
        assert findings == ["[+] ['soap_param', %d, '/a.cgi', 'p3=']" % d.port]
        assert "signal 11 ended 'httpd'; its registers hold bytes of this probe" in out
    else:
        assert findings == []
        assert "[*] signal 11 ended 'httpd' (1 times), no sign that a probe did it" in out
        assert any(l.startswith("[*] no probe of this step is confirmed") for l in out)
    assert "hostapd" not in "\n".join(out)


# ---------------------------------------------------------------- a log that is still being written

PROBES = [["soap_param", 80, "/a.cgi", "p%d=" % i] for i in range(150)]
COMMAND = "[ANALYZE] [PID: 77 (sh)]: sh -c ping "


@pytest.fixture
def report(tmp_path, monkeypatch, capsys):
    """report(text, probes, last): the guest logs text, then the findings are printed."""
    monkeypatch.setattr(fuzzer, "STATE", fuzzer.StepState())
    monkeypatch.setattr(fuzzer, "WORK_DIR", str(tmp_path))
    monkeypatch.setattr(fuzzer, "MODE", "ci")

    def add(text, probes=PROBES, last=False):
        with (tmp_path / "qemu.final.serial.log").open("a", newline="") as f:
            f.write(text)
        fuzzer.report_findings(probes, last)
        return capsys.readouterr().out.splitlines()
    return add


def test_a_marker_is_read_when_its_line_is_complete(report):
    assert report("\n" + COMMAND + "d34d1") == []
    assert report("23 -c 1") == []
    assert report("\n") == ["[+] %s" % PROBES[123]]
    assert report("", last=True) == []


@pytest.mark.parametrize("tail,probe", [
    ("d34d12 -c", 12), ("d34d12\r", 12), ("d34d12 d34d1", 12),
    ("d34d15", 15), ("d34d57", 57), ("d34d149", 149), ("d34d0", 0),       # no probe 150, 570, ...
    ("d34d14", None), ("d34d1", None), ("d34d", None),
])
def test_a_last_line_that_never_ends_is_not_lost(report, tail, probe):
    """The guest died: the last report looks at it, but does not take 14 for 140."""
    assert report(COMMAND + tail) == []
    out = report("", last=True)
    if probe is None:
        assert out == ["[*] the serial log breaks off after %r: a probe reached a command line, "
                       "but which one is not known" % tail]
    else:
        assert out == ["[+] %s" % PROBES[probe]]


def test_a_marker_that_is_split_by_the_length_of_its_line_is_not_cut(report):
    line = COMMAND.ljust(fuzzer.fwscan.MAX_LOG_LINE - 5, "x") + "d34d123\n"
    assert report(line) == []
    assert report(COMMAND + "d34d7\n") == ["[+] %s" % PROBES[7]]


def test_a_crash_is_read_when_all_its_registers_are_there(report, monkeypatch):
    """The first registers only say "aaaa", which every probe has."""
    monkeypatch.setattr(fuzzer, "MODE", "bof")
    half, rest = MIPS_CRASH.format("httpd", "61613431").replace("00000004 00000000", "61616161 00000000").split("[   21.969158]")
    fuzzer.STATE.log_ends = [0] * 42
    report(half, PROBES[:42])
    fuzzer.STATE.log_ends.append(fuzzer.serial_log_size())               # probe 42; the log is late
    assert fuzzer.STATE.found == [] and report("", PROBES[:43]) == []
    fuzzer.STATE.log_ends.append(fuzzer.serial_log_size())
    out = report("[   21.969158]" + rest, PROBES[:44])
    assert out[0] == "[+] %s" % PROBES[41] and "signal 11 ended 'httpd'" in out[1] and len(out) == 2


def test_a_crash_that_begins_where_the_log_ended_before_the_last_probe_waits(report, monkeypatch):
    monkeypatch.setattr(fuzzer, "MODE", "bof")
    crash = MIPS_CRASH.format("httpd", "61616131").split("\n", 1)[1]
    assert re.match(fuzzer.KERNEL_REGEX.pattern + "potentially", crash)
    fuzzer.STATE.log_ends = [0, 0]
    assert report(crash, PROBES[:2]) == []
    fuzzer.STATE.log_ends += [fuzzer.serial_log_size()] * 2
    assert report("", PROBES[:4])[0] == "[+] %s" % PROBES[1]


def test_every_crash_of_a_report_is_checked_for_completeness(report, monkeypatch):
    monkeypatch.setattr(fuzzer, "MODE", "bof")
    crash = MIPS_CRASH.format("httpd", "61616161")
    fuzzer.STATE.log_ends = [0, 0]
    report(crash, PROBES[:1])
    fuzzer.STATE.log_ends += [fuzzer.serial_log_size()] * 2
    # the first one is old enough, the second one has just begun
    out = report(crash.split("[   21.970156]")[0], PROBES[:4])
    assert len(out) == 2 and len(fuzzer.STATE.found) == 1
    # a step of one probe: nothing is left out at its end
    fuzzer.STATE.found, fuzzer.STATE.log_ends = [], [0]
    assert [l for l in report("", PROBES[:1], last=True) if l.startswith("[+]")] == ["[+] %s" % PROBES[0]] * 2


# ---------------------------------------------------------------- the real program

RUN = ("import sys, time, runpy; sys.path.insert(0, sys.argv[1]); "
       "time.sleep = lambda s, sleep=time.sleep: sleep(min(s, 0.05)); path = sys.argv[1] + '/fuzzer.py'; "
       "sys.argv = ['fuzzer.py'] + sys.argv[2:]; runpy.run_path(path, run_name='__main__')")


class Program:
    """fuzzer.py as analyses_all.sh starts it, but with short sleeps. files: name (bytes) -> content"""

    def __init__(self, tmp_path):
        self.scratch = tmp_path / "scratch" / "7"
        self.log = self.scratch / "analysis_log"
        self.log.mkdir(parents=True)
        (tmp_path / "images").mkdir()
        (tmp_path / "analyses").mkdir()
        self.tmp_path = tmp_path

    def start(self, files, port, mode="ci", brand="netgear"):
        tree = os.fsencode(str(self.tmp_path / "tree"))
        for name, data in files.items():
            path = os.path.join(tree, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)
            os.chmod(path, 0o755)
        if files:
            subprocess.run(["tar", "czf", str(self.tmp_path / "images" / "7.tar.gz"), "-C", tree, "."], check=True)
        (self.log / "nmap_log.txt").write_text(
            '<nmaprun><host><ports><port portid="%d"><state state="open"/></port></ports></host></nmaprun>' % port)
        self.out, self.err = self.tmp_path / "out", self.tmp_path / "err"
        with self.out.open("wb") as out, self.err.open("wb") as err:
            return subprocess.Popen(
                [sys.executable, "-c", RUN, str(FUZZER), mode, brand, "7", "127.0.0.1", str(self.scratch), str(self.log)],
                cwd=self.tmp_path / "analyses", env=dict(os.environ, PYTHONIOENCODING="utf-8:strict"),
                stdout=out, stderr=err)

    def run(self, *args, meanwhile=lambda p: None, **kwargs):
        with self.start(*args, **kwargs) as p:
            try:
                meanwhile(p)
                p.wait(timeout=60)
            finally:
                p.kill()
        assert "Traceback" not in self.err.read_text(), self.err.read_text()
        assert not (self.log / "fuzzer_image").exists()
        return p.returncode, self.out.read_text()


@pytest.fixture
def program(tmp_path):
    return Program(tmp_path)


def test_a_missing_tarball_is_not_a_success(program, device):
    rc, out = program.run({}, device(lambda r: (200, {}, b"")).port)
    assert rc == 1 and "[-] extracting ../images/7.tar.gz failed" in out


def test_cgi_name_that_is_not_utf8(program, device):
    paths = []
    d = device(lambda r: (paths.append(r.path), (200, {}, b""))[1])
    rc, out = program.run({b"www/\xff\xe9.cgi": b"\x7fELF\0name=\0"}, d.port)
    assert rc == 0 and "\\udcff\\udce9.cgi" in out
    assert [p.encode("latin-1").split(b"?")[0] for p in paths] == [b"/\xff\xe9.cgi"]


def test_linksys_forms_get_the_action_apply(program, device, tmp_path):
    form = b'<form action="/apply.cgi"><input name="action" value=""><input name="a" value="1"></form>'
    rc, out = program.run({b"www/a.htm": form}, device(lambda r: (200, {}, b"")).port, brand="linksys")
    assert rc == 0 and "/apply.cgi [['get', {'action': 'Apply', 'a': '1'}]]" in out


@pytest.mark.parametrize("name,data", [
    (b"etc/upnp.conf", b"a" * (1 << 20)),
    (b"etc/upnp.conf", b" ".join(b"x%d:" % i for i in range(150000))),
    (b"www/a.js", b"result_xml.Set(,," * 61000),
    (b"www/a.js", b"result_xml.Set(" + b"," * (1 << 20)),
    (b"www/a.htm", b"action=" + b"<p>" * (1 << 20)),                  # 3 MB: not parsed
    (b"www/hnap/Set.xml", b"soap:Envelope" + b"<a></a>" * 150000),
], ids=["word", "names", "calls", "commas", "large page", "template"])
def test_a_hostile_file_of_1_mb_is_read_quickly(program, device, name, data):
    d = device(lambda r: (200, {}, b""))
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import fuzzer; fuzzer.IID, fuzzer.LOG_DIR = '7', sys.argv[2]; "
            "maps = fuzzer.get_information(); assert len(maps[2]) <= 5000; "
            "[next(iter(fuzzer.get_hnap_reqs(t, 0))) for t in maps[1].values()]")
    path = os.path.join(os.fsencode(str(program.log)), b"fuzzer_image", name)
    os.makedirs(os.path.dirname(path))
    with open(path, "wb") as f:
        f.write(data)
    start = time.monotonic()
    subprocess.run([sys.executable, "-c", code, str(FUZZER), str(program.log)], stdout=subprocess.DEVNULL,
                   check=True, timeout=20)
    assert time.monotonic() - start < 15


def test_the_time_limit_ends_the_step_with_its_findings(program, device):
    """`timeout` in analyses_all.sh sends SIGTERM first, to the program and to its process group."""
    serial = program.scratch / "qemu.final.serial.log"

    def answer(r):
        if "=d34d3" in r.body:
            with serial.open("a") as f:
                f.write(MARKER)
        return 200, {}, b""

    def time_is_up(p):
        """Not after some seconds: a slow machine would not have sent the fourth probe."""
        end = time.monotonic() + 60
        while len(d.seen) < 6 and p.poll() is None and time.monotonic() < end:
            time.sleep(0.01)
        p.send_signal(signal.SIGTERM)
        p.send_signal(signal.SIGTERM)

    d = device(answer)
    strings = b"\x7fELF\0" + b"".join(b"p%d=\0" % i for i in range(1000, 4000))
    rc, out = program.run({b"www/a.cgi": strings}, d.port, meanwhile=time_is_up)
    assert rc == 124 and 6 <= len(d.seen) < 3000
    findings = [l for l in out.splitlines() if l.startswith("[+] ['soap_param'")]
    assert len(findings) == 1 and findings[0].endswith("'p1003=']")
    assert "not everything was tested" in out


def test_findings_survive_a_sigkill_while_the_step_waits_for_the_guest(program, monkeypatch):
    """run_mode.sh kills the tools of a guest that left the network."""
    monkeypatch.setenv("FIRMAE_GUEST_LIMIT", "300")
    serial = program.scratch / "qemu.final.serial.log"
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        for n in range(3):
            with server.accept()[0] as c:
                c.recv(10000)
                if n == 1:
                    serial.write_text(MARKER.replace("d34d3", "d34d1"))
                c.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
        server.close()

    threading.Thread(target=serve, daemon=True).start()
    strings = b"\x7fELF\0" + b"".join(b"p%d=\0" % i for i in range(10, 40))
    p = program.start({b"www/a.cgi": strings}, server.getsockname()[1])
    try:
        end = time.monotonic() + 6
        while b"waiting up to" not in program.out.read_bytes() and time.monotonic() < end:
            time.sleep(0.05)
        assert p.poll() is None
    finally:
        p.kill()
        p.wait()
    out = program.out.read_text()
    assert out.count("[+] ['soap_param'") == 1
    assert 265 <= int(re.search(r"waiting up to (\d+) s for it", out).group(1)) <= 270
    assert out.index("[+]") < out.index("waiting up to")


# ---------------------------------------------------------------- linear patterns

SET_CASES = ['result_xml.Set("a/b", "c");', 'x result_xml.Set(a,b);c,d);e', "result_xml.Set(a);b,c);",
             "result_xml.Set(a);", "result_xml.Set(a,b)", "result_xml_Set(,);result_xml.Set(,);",
             "result_xml.Set(\n,);", "a,);result_xml.Set(x", "result_xml.Set(result_xml.Set(,);\r\nresult_xml.Set(1,2);"]


def test_hnap_set_calls_match_the_regex():
    import random
    rnd = random.Random(1)
    parts = ["result_xml.Set(", ",", ");", "a", "\n", ")", ";"]
    cases = SET_CASES + ["".join(rnd.choice(parts) for _ in range(rnd.randrange(12))) for _ in range(3000)]
    for script in cases:
        assert list(fuzzer.hnap_set_calls(script)) == re.findall(r"result_xml.Set\(.*,.*\);", script), script


def test_upnp_regex_matches_like_the_simple_one():
    import random
    rnd = random.Random(1)
    for _ in range(3000):
        text = "".join(rnd.choice("ab-: ;1") for _ in range(rnd.randrange(14)))
        assert re.findall(fuzzer.UPNP_REGEX, text) == re.findall("[A-Za-z0-9-]+:[A-Za-z0-9:-]*", text), text
