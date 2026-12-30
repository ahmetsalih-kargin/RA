import requests
import contextlib
import hmac
import http.client
import signal
import time
import math
from urllib.parse import urlsplit

# dlink default is 'admin'/'' but password not be null
BASIC_CRED = {
    "asus": (b"admin", b"admin"),
    "belkin": (b"admin", b""),
    "dlink": (b"admin", b""),
    "netgear": (b"admin", b"password"),
    "linksys": (b"admin", b"admin"),
    "tplink": (b"admin", b"admin"),
    "trendnet": (b"admin", b""),
    "zyxel": (b"admin", b"1234"),
}
# Default passwords of the HNAP login (user Admin); the one that worked moves to the front.
# Few, and no more after MAX_FAILED_LOGINS refusals in a row: a device can lock its login.
HNAP_PASSWORDS = ["", "admin"]
MAX_FAILED_LOGINS = 6
FAILED_LOGINS = 0
PRIVATE_KEY = ""  # of the last HNAP login, "" if it failed; HNAP_AUTH signs with it
MAX_REDIRECTS = 5
TIMEOUT = 10.0  # seconds, for the connection and for every read
MAX_TIME = 30.0  # seconds for all of a request: TIMEOUT starts again with every byte
MAX_REPLY = 1 << 20  # bytes of a reply that are read

# what a request raises when there is no (usable) answer; requests' own errors are OSErrors
NET_ERRORS = (OSError, ValueError, http.client.HTTPException)


RUNNING = False  # a request is under way
CANCELLED = False


def interrupt(signum=None, frame=None):
    """Signal handler: the running request ends with a TimeoutError (a NET_ERROR)."""
    if not RUNNING:
        return
    while frame is not None:
        if frame.f_globals.get("__name__") in ("queue", "threading", "weakref"):
            # the lock of urllib3's connection pool could stay locked: in a moment
            signal.setitimer(signal.ITIMER_REAL, 0.01, 1.0)
            return
        frame = frame.f_back
    raise TimeoutError("the request took too long or the step must end")


def cancel(frame=None):
    """For a signal handler: end the running request and refuse every later one."""
    global CANCELLED
    CANCELLED = True
    interrupt(None, frame)


@contextlib.contextmanager
def time_limit():
    """Everything that one request does belongs in here (main thread only)."""
    global RUNNING
    previous = signal.signal(signal.SIGALRM, interrupt)
    try:
        RUNNING = True
        # and again every second: an exception that is raised in a destructor is lost
        signal.setitimer(signal.ITIMER_REAL, MAX_TIME, 1.0)
        if CANCELLED:
            interrupt()
        yield
    finally:
        RUNNING = False
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class BoundedReplies(requests.adapters.HTTPAdapter):
    """Reads at most MAX_REPLY bytes of every reply, also of a redirect: the
    firmware decides how long it is, and requests keeps all of it in memory."""

    def send(self, request, **kwargs):
        kwargs["stream"] = True
        r = super().send(request, **kwargs)
        body = bytearray()
        try:
            for chunk in r.iter_content(8192):
                body += chunk
                if len(body) >= MAX_REPLY:
                    break
        except (requests.exceptions.ChunkedEncodingError, requests.exceptions.ContentDecodingError) as e:
            # not like a port that does not answer: status line and headers were there
            r.broken = repr(e)[:120]
        r.close()
        r._content, r._content_consumed = bytes(body[:MAX_REPLY]), True
        return r


def broken(r):
    """Why the answer broke off after its headers, "" if it is complete."""
    return getattr(r, "broken", "")


def new_session():
    session = requests.Session()
    # no proxy (http_proxy) and no ~/.netrc: what we send is for the guest only
    session.trust_env = False
    session.mount("http://", BoundedReplies())
    return session


def origin(url):
    parts = urlsplit(url)
    return parts.scheme, parts.netloc if ":" in parts.netloc else parts.netloc + ":80"


def request(method, url, session=None, **kwargs):
    """requests.request, or that of session, but it follows a redirect only to the
    scheme, host and port of url (login pages answer 302). The firmware answers here:
    with `307 Location: http://127.0.0.1/` we would send the payload, as root, to a
    service of the host or to the LAN."""
    kwargs.setdefault("timeout", TIMEOUT)
    if session is None:
        with new_session() as session:
            return request(method, url, session, **kwargs)
    with time_limit():
        r = session.request(method, url, allow_redirects=False, **kwargs)
        for _ in range(MAX_REDIRECTS):
            if broken(r) or r.next is None or origin(r.next.url) != origin(url):
                break
            r = session.send(r.next, timeout=kwargs["timeout"], allow_redirects=False)
    return r


def hmac_md5(key, msg):
    return hmac.new(key.encode(), msg.encode(), "md5")


def HNAP_AUTH(SOAPAction, privateKey):
    b = math.floor(int(time.time())) % 2000000000
    b = str(b)[:-2]
    h = (
        hmac_md5(privateKey, b + '"http://purenetworks.com/HNAP1/' + SOAPAction + '"')
        .hexdigest()
        .upper()
    )
    return h + " " + b


def check_login_type(ip):
    headers = requests.utils.default_headers()
    headers[
        "User-Agent"
    ] = "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; Touch; rv:11.0) like Gecko"
    # headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
    headers["Referer"] = "http://" + ip
    try:
        r = request("get", "http://" + ip, headers=headers)
    except NET_ERRORS:
        return "connction error"

    if r.status_code == 401:
        return "basic"
    elif r.text.find("/info/Login.html") != -1:  # dlink hnap
        return "dlink_hnap"
    elif (
        r.text.find("log_pass") != -1 or r.text.find("login_auth.asp") != -1
    ):  # dlink normal login
        return "dlink_asp"
    elif r.text.find("setup_top.htm") != -1:
        return "belkin"
    elif (
        r.text.find("location.replace('login.htm')") != -1
        or r.text.find("login.ccp") != -1
    ):
        return "trendnet_ccp"
    else:
        return "unknown"


def between(text, start, end):
    """The part of text between the two tags, "" if one of them is missing."""
    value, found, _ = text.partition(start)[2].partition(end)
    return value if found else ""


def hnap_login(ip, s, headers):
    """Log the session s in with the first default password that the device takes. If it
    takes none, PRIVATE_KEY stays empty: DIR-868L accepts requests that are signed with
    the empty key as long as nobody is logged in with their cookie."""
    global PRIVATE_KEY, FAILED_LOGINS

    def send(action, password="", session=None):
        payload = (
            '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Login xmlns="http://purenetworks.com/HNAP1/"><Action>'
            + action
            + "</Action><Username>Admin</Username><LoginPassword>"
            + password
            + "</LoginPassword><Captcha></Captcha></Login></soap:Body></soap:Envelope>"
        )
        data = request("post", "http://" + ip + "/HNAP1/", session, headers=headers, data=payload).text
        return data, between(data, "<LoginResult>", "</LoginResult>").strip().lower()

    PRIVATE_KEY = ""
    results = []
    for password in list(HNAP_PASSWORDS):
        headers.pop("HNAP_AUTH", None)
        data, result = send("request")
        challenge = between(data, "<Challenge>", "</Challenge>")
        # the page's script sets this cookie; every later request needs it, too
        s.cookies.set("uid", between(data, "<Cookie>", "</Cookie>"), domain=urlsplit("http://" + ip).hostname)
        if FAILED_LOGINS >= MAX_FAILED_LOGINS:
            return
        if challenge:
            key = hmac_md5(between(data, "<PublicKey>", "</PublicKey>") + password, challenge).hexdigest().upper()
            headers["HNAP_AUTH"] = HNAP_AUTH("Login", key)
            data, result = send("login", hmac_md5(key, challenge).hexdigest().upper(), s)
            if result in ("success", "ok"):
                PRIVATE_KEY, FAILED_LOGINS = key, 0
                HNAP_PASSWORDS.remove(password)
                HNAP_PASSWORDS.insert(0, password)
                return
        FAILED_LOGINS += 1
        results.append(result[:40])
        if "lock" in result or "reboot" in result:       # too many failures already
            FAILED_LOGINS = MAX_FAILED_LOGINS
            print("[-] HNAP login is locked (LoginResult {!r}), going on with an empty key".format(result[:40]))
            return
    if FAILED_LOGINS == len(results):       # said once
        print("[-] HNAP login failed with every default password (LoginResult {}), "
              "going on with an empty key".format(results))


def get_session(brand, ip):
    """(login type, requests.Session that is logged in as far as we know how)"""
    s = new_session()
    login_type = check_login_type(ip)
    if login_type == "basic":
        s.auth = BASIC_CRED.get(brand)
        if s.auth is None:
            print("[-] no default password known for brand {!r}: not logged in".format(brand))
        return login_type, s

    elif login_type == "dlink_asp":
        headers = requests.utils.default_headers()
        headers[
            "User-Agent"
        ] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
        headers["Origin"] = "http://" + ip
        headers["Referer"] = "http://" + ip
        headers["Cache-Control"] = "max-age=0"
        payload = {
            "html_response_page": "login_fail.asp",
            "login_name": "YWRtaW4A",
            "login_pass": "",
            "graph_id": "d360e",
            "log_pass": "",
            "graph_code": "",
            "Login": "Log In",
        }
        request("post", "http://{}/login.cgi".format(ip), s, headers=headers, data=payload)
        return login_type, s

    elif login_type == "dlink_hnap":
        headers = requests.utils.default_headers()
        headers[
            "User-Agent"
        ] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
        headers["SOAPAction"] = '"http://purenetworks.com/HNAP1/Login"'
        headers["Origin"] = "http://" + ip
        headers["Referer"] = "http://" + ip + "/info/Login.html"
        headers["Content-Type"] = "text/xml; charset=UTF-8"
        headers["X-Requested-With"] = "XMLHttpRequest"
        hnap_login(ip, s, headers)
        return login_type, s

    elif login_type == "belkin":
        headers = requests.utils.default_headers()
        headers[
            "User-Agent"
        ] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
        headers["Origin"] = "http://" + ip
        headers["Referer"] = "http://" + ip
        headers["Cache-Control"] = "max-age=0"
        payload = {
            "totalMSec": "1539994224.535",
            "pws": "d41d8cd98f00b204e9800998ecf8427e",
            "arc_action": "login",
            "pws_temp": "",
            "action": "Submit",
        }
        request("post", "http://" + ip + "/login.cgi", s, headers=headers, data=payload)
        return login_type, s

    elif login_type == "trendnet_ccp":
        headers = requests.utils.default_headers()
        headers[
            "User-Agent"
        ] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
        headers["Origin"] = "http://" + ip
        headers["Referer"] = "http://" + ip
        payload = {
            "totalMSec": "1539994224.535",
            "pws": "d41d8cd98f00b204e9800998ecf8427e",
            "arc_action": "login",
            "pws_temp": "",
            "action": "Submit",
        }
        payload = {
            "html_response_page": "login_fail.htm",
            "login_name": "",
            "username": "admin",
            "password": "admin",
            "curr_language": "",
            "login_n": "admin",
            "login_pass": "admin",
            "lang_select": "0",
            "login": "Login",
        }
        r = request("post", "http://" + ip + "/login.ccp", s, headers=headers, data=payload)
        return login_type, s

    else:
        return login_type, s
