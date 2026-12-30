"""HTTP server and REST + SSE API for the FirmAE Web GUI (pure Python stdlib)."""

import json
import mimetypes
import os
import re
import secrets
import socket
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, config_io, docker_mgr, inspector
from .runner import JobManager, detect_environment
from .upload import MultipartReader, chunks
from .security import (
    MAX_UPLOAD_BYTES,
    check_origin,
    cookie_values,
    generate_csrf_token,
    generate_login_token,
    is_valid_iid,
    is_loopback_host,
    printable,
    replace_file,
    resolve_within,
    same_secret,
    sanitize_filename,
)

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

SMALL_BODY = 64 * 1024      # a refused request's body up to this size is read and dropped
LINGER_SECONDS = 5          # the longest wait for the client to take the answer to a larger one
KEEPALIVE_SECONDS = 15      # a sign of life in a quiet live log

# Shown without a sign-in; the only page besides the exchange of the token. The link at
# the end is for a sign-in that a strict cookie hides: after a click on another site.
LOGIN_PAGE = """<!DOCTYPE html>
<html lang="tr">
<head><meta charset="UTF-8" /><title>FirmAE</title>%s</head>
<body style="font-family: sans-serif; max-width: 42em; margin: 3em auto; padding: 0 1em; line-height: 1.5">
<h1>FirmAE</h1>
%s
</body>
</html>
"""
LOGIN_NEEDED = LOGIN_PAGE % ("", """<p>Paneli açmak için, onu başlattığın terminalde yazan bağlantıyı aç.
Panel her başlatıldığında yeni bir bağlantı verir, eskisi artık geçmez.</p>
<p lang="en">To open the panel, open the link shown in the terminal where you started it.
Every start of the panel gives a new link, the old one is no longer valid.</p>
<p>Bağlantıyı açtığın hâlde bu sayfayı görüyorsan, tarayıcında 127.0.0.1 için çerezlere ve site verilerine izin ver.</p>
<p lang="en">If you see this page although you opened that link, allow cookies and site data for 127.0.0.1
in your browser.</p>
<p><a href="/">Yeniden dene / <span lang="en">Try again</span></a></p>""")
LOGIN_ERROR = ("Not signed in: open the link shown in the terminal where the panel was started "
               "(every start gives a new one)")

# The live log of a job. EventSource cannot send a header: it needs the job's own ticket
STREAM_PATH = re.compile(r"/api/jobs/([a-f0-9]{12})/stream")


def login_done(key=""):
    """A page that moves on by itself, not a 303: when another program's page opened the
    address, browsers keep a strict cookie back from the redirected request too. The part
    after "#" stays in the browser; app.js takes the key from there."""
    address = f"/#key={key}" if key else "/"
    return LOGIN_PAGE % (
        f'<meta http-equiv="refresh" content="0; url={address}" />',
        f'<p><a href="{address}">Panele geç / <span lang="en">Continue to the panel</span></a></p>')


class FirmAEHTTPServer(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets a second program, also another user's, listen on the
    # same port and receive our requests with the token
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def __init__(self, server_address, root, csrf_token=None, login_token=None):
        host, port = server_address
        if not is_loopback_host(host):
            raise ValueError("FirmAE GUI requires a loopback address")
        if host == "::1":
            self.address_family = socket.AF_INET6
        if host == "localhost":
            server_address = ("127.0.0.1", port)
        self.firmae_root = os.path.abspath(root)
        self.csrf_token = csrf_token or generate_csrf_token()     # the page's key, see _has_key
        self.login_token = login_token or generate_login_token()
        self.session = secrets.token_hex(32)
        self.signed_in = threading.Event()        # somebody has used the token
        self.jobs = JobManager(self.firmae_root)
        self.replacing = threading.Lock()
        super().__init__(server_address, FirmAEHandler)
        # cookies do not know ports: a second panel must not overwrite this one's
        self.cookie_name = "firmae_panel_%d" % self.server_address[1]

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def finish_streams(self, seconds=2):
        """Before the program ends: the last lines of the jobs are still on their way to the pages."""
        deadline = time.monotonic() + seconds
        for thread in threading.enumerate():
            if getattr(thread, "live_log_of", None) is self:
                thread.join(max(0, deadline - time.monotonic()))

    @property
    def login_url(self):
        host, port = self.server_address[:2]
        host = f"[{host}]" if ":" in host else host
        return f"http://{host}:{port}/?token={self.login_token}"


class FirmAEHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    unread = 0              # bytes of the request's body that nobody has read; None: unknown
    linger = False

    def parse_request(self):
        self.unread = 0
        if not super().parse_request():
            return False
        if self.request_version == "HTTP/0.9":        # has no headers, so neither Host nor cookie
            self.send_error(HTTPStatus.HTTP_VERSION_NOT_SUPPORTED)
            return False
        lengths = self.headers.get_all("Content-Length", [])
        if lengths or "Transfer-Encoding" in self.headers:
            plain = len(lengths) == 1 and re.fullmatch(r"[0-9]{1,18}", lengths[0].strip())
            self.unread = int(lengths[0]) if plain and "Transfer-Encoding" not in self.headers else None
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or not re.fullmatch(
            r"(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?", hosts[0], re.I
        ):
            self.linger = self.unread != 0
            self.send_error(HTTPStatus.BAD_REQUEST, "Local Host header required")
            return False
        return True

    def log_message(self, format, *args):
        # Quiet normal polling requests; keep errors visible on stderr
        if args and len(args) >= 2 and str(args[1]).startswith(("4", "5")):
            # a mistyped link still shows most of the token
            args = tuple(re.sub(r"(?i)((?:token|ticket)=)[^&\s]*", r"\1***", a) if isinstance(a, str) else a
                         for a in args)
            super().log_message(format, *args)

    def finish(self):
        if self.linger:
            # The client may still be sending. Closing now would reset the connection, and
            # it would lose the answer: say that we are done and take what comes.
            try:
                self.connection.shutdown(socket.SHUT_WR)
                self.connection.settimeout(LINGER_SECONDS)
                deadline = time.monotonic() + LINGER_SECONDS
                while time.monotonic() < deadline and self.connection.recv(1 << 16):
                    pass
            except OSError:
                pass
        super().finish()

    # ------------------------------------------------------------------ helpers

    def _drop_body(self):
        """Before the answer: what is left of the body must not be taken for the next request."""
        left, self.unread = self.unread, 0
        if left is None or left > SMALL_BODY:
            self.close_connection = self.linger = True
        elif left:
            self.rfile.read(left)

    def _send_common_headers(self, referrer="same-origin"):
        self._drop_body()
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", referrer)
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';",
        )

    @staticmethod
    def _json(data):
        # Half a surrogate pair (a file name that is not valid Unicode) cannot be encoded;
        # "backslashreplace" makes it \udcff, which is JSON's own notation for it.
        return json.dumps(data, ensure_ascii=False).encode("utf-8", "backslashreplace")

    def _send_json(self, data, status=HTTPStatus.OK):
        body = self._json(data)
        self.send_response(status)
        self._send_common_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status, message, reason=None):
        """`reason`: "login" when the page has to say how to sign in, see checkAnswer() in app.js."""
        self._send_json({"error": message, "reason": reason} if reason else {"error": message}, status=status)

    def _send_page(self, page, status, cookie=None):
        body = page.encode("utf-8")
        self.send_response(status)
        self._send_common_headers(referrer="no-referrer")         # the address can hold the token
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self, max_bytes=1 << 20):
        length = self.unread
        if length is None:
            raise ValueError("Invalid Content-Length")
        if length > max_bytes:
            raise ValueError("Request body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        self.unread = 0
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError) as e:
            raise ValueError(f"Invalid JSON: {e}") from e

    # ------------------------------------------------------------------ sign-in

    def _signed_in(self):
        return any(same_secret(value, self.server.session)
                   for value in cookie_values(self.headers, self.server.cookie_name))

    def _has_key(self):
        """The cookie alone opens nothing but the empty page. Browsers send it to every port
        of 127.0.0.1, so also to other accounts' programs and to the web page of an emulated
        device. The key is only in the answer to the token of the printed link, and the page
        keeps it in its storage, which each port has for itself."""
        return same_secret(self.headers.get("X-FirmAE-Token", ""), self.server.csrf_token)

    def _sign_in(self, token):
        """`/?token=...`: exchange the token for a cookie that scripts cannot read, and the key."""
        if same_secret(token, self.server.login_token):
            self.server.signed_in.set()
            self._send_page(login_done(self.server.csrf_token), HTTPStatus.OK, cookie=(
                f"{self.server.cookie_name}={self.server.session}; Path=/; HttpOnly; SameSite=Strict"))
        elif self._signed_in():
            self._send_page(login_done(), HTTPStatus.OK)
        else:
            self._send_page(LOGIN_NEEDED, HTTPStatus.UNAUTHORIZED)

    def _may_change(self):
        """For every request that is not a GET; answers it when it is refused."""
        if not (self._signed_in() and self._has_key()):
            self._send_error_json(HTTPStatus.UNAUTHORIZED, LOGIN_ERROR, "login")
            return False
        origin = self.headers.get("Origin", "")
        host = self.headers.get("Host", "")
        if not check_origin(origin, host):
            self._send_error_json(HTTPStatus.FORBIDDEN, "Cross-origin request rejected")
            return False
        return True

    # ------------------------------------------------------------------ GET

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/" and "token" in qs:
            self._sign_in(qs["token"][0])
            return
        signed_in = self._signed_in()
        if path.startswith("/api/"):
            stream = STREAM_PATH.fullmatch(path)
            if signed_in and stream:
                self._stream_job_sse(stream.group(1), qs)
            elif signed_in and self._has_key():
                self._handle_api_get(path, qs)
            else:
                self._send_error_json(HTTPStatus.UNAUTHORIZED, LOGIN_ERROR, "login")
        elif signed_in:
            self._serve_static(path)
        else:
            self._send_page(LOGIN_NEEDED, HTTPStatus.UNAUTHORIZED)

    def _serve_static(self, url_path):
        rel = "index.html" if url_path in ("/", "") else url_path.lstrip("/")
        target = resolve_within(STATIC_DIR, rel, allow_symlink=False)
        if not target or not os.path.isfile(target):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")
            return

        with open(target, "rb") as f:
            data = f.read()

        ctype, _ = mimetypes.guess_type(target)
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"

        self.send_response(HTTPStatus.OK)
        self._send_common_headers()
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle_api_get(self, path, qs):
        root = self.server.firmae_root

        if path == "/api/status":
            env = detect_environment(root)
            binaries = inspector.check_binaries_status(root)
            fws = inspector.list_firmwares(root)
            scratch = inspector.list_scratch(root)
            docker_st = docker_mgr.get_docker_status()
            self._send_json({
                "version": __version__,
                "env": env,
                "binaries": binaries,
                "docker": docker_st,
                "counts": {
                    "firmwares": len(fws),
                    "scratch": len(scratch),
                    "web_reachable": sum(1 for s in scratch if s.get("web")),
                    "active_jobs": self.server.jobs.active_count(),
                },
            })
            return

        if path == "/api/firmwares":
            self._send_json({
                "firmwares": inspector.list_firmwares(root),
                "hwmock_configs": inspector.list_hwmock_configs(root),
            })
            return

        if path == "/api/config":
            try:
                cfg = config_io.read_config(root)
                self._send_json({"config": cfg})
            except OSError as e:
                self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, str(e))
            return

        if path == "/api/scratch":
            self._send_json({"items": inspector.list_scratch(root)})
            return

        if path == "/api/hwreport":
            self._send_json(inspector.build_aggregate_hw_report(root))
            return

        # /api/scratch/<iid> or /api/scratch/<iid>/logs/<filename>
        m_log = re.fullmatch(r"/api/scratch/([1-9][0-9]{0,17})/logs/([^/]+)", path)
        if m_log:
            iid, fname = m_log.group(1), urllib.parse.unquote(m_log.group(2))
            tail = qs.get("tail", ["262144"])[0]
            try:
                tail_n = int(tail)
            except ValueError:
                tail_n = 262144
            res = inspector.read_scratch_log(root, iid, fname, tail_bytes=tail_n)
            if not res:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Log file not found or unreadable")
                return
            self._send_json(res)
            return

        m_iid = re.fullmatch(r"/api/scratch/([1-9][0-9]{0,17})", path)
        if m_iid:
            iid = m_iid.group(1)
            item = inspector.read_scratch_item(root, iid, include_full=True)
            if not item:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Scratch IID not found")
                return
            self._send_json({"item": item})
            return

        if path == "/api/jobs":
            self._send_json({"jobs": self.server.jobs.list_jobs()})
            return

        m_job = re.fullmatch(r"/api/jobs/([a-f0-9]{12})", path)
        if m_job:
            job = self.server.jobs.get_job(m_job.group(1))
            if not job:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Job not found")
                return
            self._send_json({"job": job.summary(), "logs": job.get_logs()})
            return

        if path == "/api/docker":
            self._send_json({"docker": docker_mgr.get_docker_status()})
            return

        m_dlog = re.fullmatch(r"/api/docker/containers/([^/]+)/logs", path)
        if m_dlog:
            cid = urllib.parse.unquote(m_dlog.group(1))
            tail = qs.get("tail", ["200"])[0]
            try:
                tail_n = int(tail)
            except ValueError:
                tail_n = 200
            logs, err = docker_mgr.container_logs(cid, tail=tail_n)
            if logs is None:
                self._send_error_json(HTTPStatus.BAD_REQUEST, err)
                return
            self._send_json({"container": cid, "logs": logs})
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def _stream_job_sse(self, job_id, qs):
        job = self.server.jobs.get_job(job_id)
        if not job or not same_secret(qs.get("ticket", [""])[0], job.ticket):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Job not found")
            return

        # Where to go on: the page asks with `from`, a browser that reconnects by itself
        # tells the id of the last event it got.
        seq = 0
        for given in (qs.get("from", [""])[0], self.headers.get("Last-Event-ID", "")):
            if re.fullmatch(r"[0-9]{1,18}", given):
                seq = max(seq, int(given))

        threading.current_thread().live_log_of = self.server      # see finish_streams
        self.close_connection = True
        self.send_response(HTTPStatus.OK)
        self._send_common_headers()
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        def event(ev_type, payload):
            number = b"id: %d\n" % payload["seq"] if ev_type == "log" else b""
            return number + b"event: %s\ndata: %s\n\n" % (ev_type.encode(), self._json(payload))

        shown = None
        done = False
        try:
            while not done:
                lines, missing, summary = job.follow(seq, timeout=KEEPALIVE_SECONDS if shown else 0)
                events = []
                state = [summary[k] for k in ("status", "stage", "iid", "stopping")]
                if state != shown or not lines:
                    shown = state
                    events.append(event("status", summary))
                if missing:
                    events.append(event("log", {
                        "seq": seq + missing, "stream": "system",
                        "ts": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                        "text": f"[gui] {missing} lines are missing here: the panel keeps only the end of a long log"}))
                events += [event("log", line) for line in lines]
                seq = lines[-1]["seq"] if lines else seq
                done = summary["status"] != "running" and seq >= summary["line_count"]
                if done:
                    events.append(event("done", summary))
                self.wfile.write(b"".join(events))
        except OSError:             # the browser has gone
            pass

    # ------------------------------------------------------------------ POST / PUT / DELETE

    def do_POST(self):
        if not self._may_change():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/api/firmwares/upload":
            self._handle_firmware_upload()
            return

        if path == "/api/jobs":
            try:
                body = self._read_json_body()
                summary = self.server.jobs.start_emulation(body)
                self._send_json({"job": summary}, status=HTTPStatus.CREATED)
            except ValueError as e:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(e))
            return

        m_stop = re.fullmatch(r"/api/jobs/([a-f0-9]{12})/stop", path)
        if m_stop:
            ok, msg = self.server.jobs.stop_job(m_stop.group(1))
            if not ok:
                self._send_error_json(HTTPStatus.BAD_REQUEST, msg)
                return
            self._send_json({"ok": True, "message": msg})
            return

        if path == "/api/docker/build":
            try:
                body = self._read_json_body()
                summary = self.server.jobs.start_docker_build(body)
                self._send_json({"job": summary}, status=HTTPStatus.CREATED)
            except ValueError as e:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(e))
            return

        m_cact = re.fullmatch(r"/api/docker/containers/([^/]+)/(stop|remove|restart)", path)
        if m_cact:
            cid = urllib.parse.unquote(m_cact.group(1))
            action = m_cact.group(2)
            ok, msg = docker_mgr.container_action(cid, action)
            if not ok:
                self._send_error_json(HTTPStatus.BAD_REQUEST, msg)
                return
            self._send_json({"ok": True, "message": msg})
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def do_PUT(self):
        if not self._may_change():
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/api/config":
            try:
                body = self._read_json_body()
                updated = config_io.update_config(self.server.firmae_root, body)
                self._send_json({"config": updated})
            except (ValueError, OSError) as e:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(e))
            return
        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def do_DELETE(self):
        if not self._may_change():
            return
        parsed = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/api/firmwares":
            rel = qs.get("path", [""])[0]
            if not rel:             # in the body: a URL cannot hold a name that is not valid Unicode
                try:
                    body = self._read_json_body()
                except ValueError as e:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, str(e))
                    return
                rel = body.get("path", "") if isinstance(body, dict) else ""
            fw_root = os.path.join(self.server.firmae_root, "firmwares")
            target = resolve_within(fw_root, rel, allow_symlink=False)
            if not target or not os.path.isfile(target) or os.path.basename(target).lower() == "readme.md":
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Firmware file not found or cannot be deleted")
                return
            try:
                os.unlink(target)
                self._send_json({"ok": True, "deleted": printable(rel)})
            except OSError as e:
                self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, printable(str(e)))
            return
        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def _handle_firmware_upload(self):
        """Stream a raw or multipart firmware upload safely into firmwares/."""
        length = self.unread
        if length is None or "Content-Length" not in self.headers:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Expected one Content-Length")
            return
        # From here on the body is read in parts: close the connection, and take the rest
        # of a body that is refused halfway (finish)
        self.unread = 0
        self.close_connection = self.linger = True
        if length <= 0 or length > MAX_UPLOAD_BYTES:
            self._send_error_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"File size must be between 1 byte and {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB",
            )
            return

        multipart = self.headers.get_content_type() == "multipart/form-data"
        fw_root = os.path.join(self.server.firmae_root, "firmwares")
        brand = "" if multipart else sanitize_filename(self.headers.get("X-Firmware-Brand", ""))
        parent = resolve_within(fw_root, brand) if brand else fw_root
        try:
            if not parent:
                raise ValueError("Invalid brand folder")
            reader = None
            if multipart:
                reader = MultipartReader(self.rfile, length, self.headers.get_boundary())
            else:
                filename = sanitize_filename(urllib.parse.unquote(self.headers.get("X-Firmware-Filename", "")))
                if not filename or filename.lower() == "readme.md":
                    raise ValueError("Invalid filename")
            os.makedirs(parent, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=parent, prefix=".upload-",
                                             ignore_cleanup_errors=True) as staging:
                partial = os.path.join(staging, "firmware")
                with open(partial, "xb") as out:
                    if reader is not None:
                        filename = sanitize_filename(reader.save_first_file(out))
                    else:
                        for block in chunks(self.rfile, length):
                            out.write(block)
                    written = out.tell()
                if not filename or filename.lower() == "readme.md" or not written:
                    raise ValueError("Invalid filename or empty firmware")
                rel = f"{brand}/{filename}" if brand else filename
                dest = resolve_within(fw_root, rel)
                if not dest:
                    raise ValueError("Invalid upload path")
                # Two uploads of one name: both succeed, and the file is the one that was
                # finished last. Windows refuses two replacements at the same moment.
                try:
                    with self.server.replacing:
                        replace_file(partial, dest)
                    replaced = True
                except PermissionError:
                    replaced = False
        except ValueError as e:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(e))
            return
        except OSError as e:
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"Upload failed: {e}")
            return
        if not replaced:
            self._send_error_json(HTTPStatus.CONFLICT, f"{rel} could not be replaced: it is in use by "
                                  "another program or write-protected. The old file is unchanged")
            return
        self._send_json({"ok": True, "path": rel, "name": filename, "size": written},
                        status=HTTPStatus.CREATED)
