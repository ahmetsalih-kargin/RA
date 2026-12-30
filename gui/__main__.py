"""CLI entry point for the FirmAE Web GUI.

Usage:
    python3 -m gui [--host 127.0.0.1] [--port 5000] [--no-browser] [--root DIR]

The printed address holds this start's token; without it the panel answers nobody.
"""

import argparse
import contextlib
import os
import pathlib
import signal
import sys
import tempfile
import threading
import webbrowser

from . import __version__
from .runner import STOP_GRACE
from .security import is_loopback_host
from .server import FirmAEHTTPServer

CLOSE_SECONDS = 4           # Windows ends a program 5 s after its console was closed


def find_firmae_root(explicit=None):
    if explicit:                # not another folder instead: jobs and changes would go there
        root = os.path.abspath(explicit)
        if not os.path.isfile(os.path.join(root, "firmae.config")):
            raise FileNotFoundError(f"--root {root}: there is no 'firmae.config'.")
        return root
    cwd = os.path.abspath(os.getcwd())
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for cand in (cwd, os.path.dirname(cwd), pkg_parent):
        if os.path.isfile(os.path.join(cand, "firmae.config")):
            return cand
    raise FileNotFoundError("Could not locate 'firmae.config'. Run from the FirmAE project directory or pass --root.")


def say(text):
    """print(), also when the terminal has gone (SIGHUP): the jobs must still be stopped."""
    with contextlib.suppress(OSError, ValueError):
        print(text, flush=True)


def browser_address(url):
    """What to open in the browser. Linux shows a program's arguments, and with them the
    token, to every account: there it is a file of ours that leads to `url`. In the
    home directory, because a browser that was installed as a snap cannot read /tmp.
    Nothing for root: the browser belongs to somebody else (from WSL, to Windows), who
    cannot read root's file."""
    if os.name == "nt":
        return url, None
    if os.geteuid() == 0:
        return None, None
    for directory in (os.path.expanduser("~"), None):
        with contextlib.suppress(OSError):
            fd, path = tempfile.mkstemp(prefix="firmae-panel-", suffix=".html", dir=directory)
            with open(fd, "w", encoding="utf-8") as f:
                f.write(f'<!DOCTYPE html><title>FirmAE</title>'
                        f'<meta http-equiv="refresh" content="0; url={url}"><a href="{url}">FirmAE</a>\n')
            return pathlib.Path(path).as_uri(), path
    return None, None


def open_browser(server, address, page):
    opened = False
    with contextlib.suppress(Exception):
        opened = webbrowser.open(address)
    if not opened and not server.signed_in.is_set():
        say("  No browser could be opened: open the URL above yourself.\n")
    if page:
        server.signed_in.wait(120 if opened else 0)
        remove_page(page)


def remove_page(page):
    with contextlib.suppress(OSError):
        os.unlink(page)


@contextlib.contextmanager
def stop_signals(server):
    """SIGTERM, SIGHUP (the terminal was closed) and Ctrl+Break end the panel like Ctrl+C,
    with its jobs. Once that has begun, only a Ctrl+C cuts it off."""
    def handler(signum, frame):
        if not server.jobs.closing:
            server.jobs.closing = True
            raise KeyboardInterrupt

    old = {}
    for name in ("SIGTERM", "SIGHUP", "SIGBREAK"):
        number = getattr(signal, name, None)
        if number is not None and signal.getsignal(number) != signal.SIG_IGN:     # nohup
            old[number] = signal.signal(number, handler)
    remove = on_console_close(lambda: server.jobs.shutdown_all(CLOSE_SECONDS))
    try:
        yield
    finally:
        remove()
        for number, previous in old.items():
            signal.signal(number, previous)


def on_console_close(action):
    """Windows ends us right after the handler of a closed console window (or of a
    log-off) returns; Python's signal handlers would run too late. Returns the undo."""
    if os.name != "nt":
        return lambda: None
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
    def handler(event):
        if event not in (2, 5, 6):      # CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT
            return False
        action()
        return True
    kernel32.SetConsoleCtrlHandler(handler, True)
    return lambda: kernel32.SetConsoleCtrlHandler(handler, False)


def stop_jobs(server):
    jobs = server.jobs
    count = jobs.active_count()
    if count:
        say(f"Stopping {count} job(s). They may need up to {STOP_GRACE} s to clean up; "
            "press Ctrl+C again to leave without waiting.")
    try:
        left = jobs.shutdown_all(STOP_GRACE + 10 if count else 0)
        if not left:
            server.finish_streams()
    except KeyboardInterrupt:
        left = jobs.active_count()
    if left:
        say(f"{left} job(s) are still running.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="FirmAE Web Graphical Interface")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="TCP port (default: 5000)")
    parser.add_argument("--root", default=None, help="Path to FirmAE repository root")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the web browser")
    args = parser.parse_args(argv)

    try:
        root = find_firmae_root(args.root)
    except FileNotFoundError as e:
        sys.stderr.write(f"Error: {e}\n")
        return 2

    if not is_loopback_host(args.host):
        parser.error("--host must be 127.0.0.1, localhost or ::1")

    try:
        server = FirmAEHTTPServer((args.host, args.port), root=root)
    except OSError as e:
        sys.stderr.write(f"Error: cannot listen on {args.host} port {args.port}: {e}\n"
                         "Is another panel still running? Stop it, or choose another port with --port.\n")
        return 1

    say(f"FirmAE Web GUI v{__version__}")
    say(f"  Workspace : {root}")
    say(f"  URL       : {server.login_url}")
    say("  Only this link opens the panel. It is valid until the panel ends; do not share it.")
    say("  Press Ctrl+C to stop.\n")

    address, page = (None, None) if args.no_browser else browser_address(server.login_url)
    if not address and not args.no_browser:
        say("  Open the URL above in your browser yourself.\n")
    try:
        with stop_signals(server):
            try:
                if address:
                    timer = threading.Timer(0.6, open_browser, (server, address, page))
                    timer.daemon = True
                    timer.start()
                server.serve_forever()
            except KeyboardInterrupt:
                server.jobs.closing = True
                say("\nShutting down FirmAE Web GUI...")
            finally:
                # First the port: nobody answers there any more, and a browser that is
                # refused says so, while one that is let in waits for ever. Live logs go on.
                server.server_close()
                stop_jobs(server)
    finally:
        if page:
            remove_page(page)
    return 0


if __name__ == "__main__":
    sys.exit(main())
