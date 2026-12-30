#!/usr/bin/env python3

from xml.etree.ElementTree import parse, ParseError
from bs4 import BeautifulSoup
import bisect
import collections
import itertools
import os
import shutil
import signal
import sys
import subprocess
import socket
import time
import datetime
import re
import fwscan
import login
import requests

MODE = None
BRAND = None
IID = None
TARGET = None
WORK_DIR = ""
LOG_DIR = None
LOGIN_TYPE = "unknown"
SESSION = None
# Firmware file names are attacker-controlled, so scanning the extracted image
# must never go through a shell (SECURITY.md S1). These are the regexes the old
# `strings <file> | grep -P '...' | sort | uniq` pipelines used; see fwscan.py.
CGI_REGEX = r"^/?[A-Za-z0-9]+\.cgi$"
PARAM_REGEX = r"^(\?)?[A-Za-z0-9]+=$"
HEADER_REGEX = r"^(\?)?[A-Za-z0-9]+:$"
# the lookbehind keeps it linear: no new attempt inside a word that has no ":"
UPNP_REGEX = "(?<![A-Za-z0-9-])[A-Za-z0-9-]+:[A-Za-z0-9:-]*"
HNAP_REGEX = "/HNAP1/[A-Za-z0-9]+"
# How many names of one kind, and how long ones, are taken from the firmware.
# Real images have some dozens; every one costs at least one request.
MAX_NAMES = 5000
MAX_NAME_LENGTH = 1024


def guest_wait(limit):
    """For how many seconds a port may be silent before it is given up. `limit` is
    FIRMAE_GUEST_LIMIT: run_mode.sh kills the tools when the guest was away from the
    network for so many seconds, more for an image that starts slowly. We must be done
    before that, and the last check of every open port takes some three seconds.
    Without the limit nobody watches the guest."""
    if limit.isascii() and limit.isdigit() and len(limit) <= 6 and int(limit) >= 120:
        return int(limit) - 30
    return 120


# When a port no longer answers. A failed request alone means nothing: a probe can
# crash the web server or make the firmware restart its network services. Five in a
# row are no longer about one probe. Then we wait until the port was silent for
# RESTART_WAIT seconds: init or a watchdog restarts a server within some seconds, a
# reboot of the guest takes about as long as its start.
MAX_FAILURES = 5
RESTART_WAIT = guest_wait(os.environ.get("FIRMAE_GUEST_LIMIT", ""))
REPORT_INTERVAL = 60    # seconds; findings are printed at least this often
WEB_PORTS = [80, 8181, 8080]

# exit codes, as in firmae/errors.py
EXIT_ERROR = 1
EXIT_UNREACHABLE = 50
EXIT_TIMEOUT = 124

PAYLOAD_LIST = []
key_value_map = {}

POST_PACKET = """POST {uri} HTTP/1.1
Host: {host}
Content-Type: text/xml
Content-Length: {length}
{header}
{body}"""

HNAP_PACKET = """POST /HNAP1/ HTTP/1.1
Host: {host}
SOAPAction: "http://purenetworks.com{soap}"
Content-Length: {length}
{header}
{data}"""

SOAP_PACKET = """POST {uri}?{param}{payload} HTTP/1.1
Host: {host}
Content-Type: text/xml
SOAPAction: "whatever-serviceType#whatever-action"
Content-Length: {length}
{header}
{body}"""

# ST:urn:schemas-upnp-org:service:WANIPConnection:1;{};ls\r\n".format(cmd)
# ST:uuid:`" + cmd + b"`
SSDP_PACKET = """M-SEARCH * HTTP/1.1
Host:239.255.255.250:1900
ST:{st}
MX:2
Man:"ssdp:discover"

"""

makebuf = lambda n: ("a" * (8 - len(str(n))) + str(n)) * 1250


class StepState:
    """What happened in this step (this process) so far."""

    def __init__(self):
        self.exit_code = 0
        self.stopped = False      # SIGTERM: the step ran into its time limit
        self.failures = {}        # port -> requests without an answer since the last answer
        self.answered = set()     # ports that nmap found open or that answered us
        self.lost = set()         # ports that were given up
        self.last_request = time.monotonic()      # end of the latest request
        self.silent_since = {}    # port -> when its requests without an answer began
        self.target_gone = False  # a port was given up and no other one answers either
        self.login_refused = False
        self.log_start = 0        # size of the serial log when the step began
        self.log_ends = []        # ... and after each probe
        self.found = []           # printed findings: probe numbers (ci), log offsets (bof)
        self.next_report = 0


STATE = StepState()


def fail(code, message):
    """The step goes on or ends, but its exit code is not 0 any more."""
    print("[-] " + message)
    STATE.exit_code = STATE.exit_code or code


def strip_html_comments(data):
    """Remove <!-- ... --> comments (also multi-line) from bytes. Same result as
    re.sub(b"<!--.*?-->", b"", data, flags=re.DOTALL), but linear: with DOTALL the
    regex rescans to the end of the file for every unclosed "<!--"."""
    out = []
    pos = 0
    while True:
        start = data.find(b"<!--", pos)
        if start < 0:
            break
        end = data.find(b"-->", start + 4)
        if end < 0:
            break
        out.append(data[pos:start])
        pos = end + 3
    out.append(data[pos:])
    return b"".join(out)


def readHTML(filepath):
    """Decoded file content without HTML comments. Raises OSError or
    UnicodeDecodeError on an unreadable, too large or non-UTF-8 file (callers skip
    the file)."""
    return strip_html_comments(fwscan.read_text(filepath)).decode()


def image_dir():
    """Directory the image is extracted to: below scratch/<IID>, because the
    checkout is read-only in Docker mode. Relative to the cwd, so that the path
    checks in get_information (".htm", ".js") never match FirmAE's own location."""
    if not str(IID).isdigit():
        raise ValueError("invalid image id: %r" % (IID,))
    return os.path.relpath(os.path.join(LOG_DIR, "fuzzer_image"))


def preprocess():
    for q_l in ["", "'", '"']:
        for q_r in ["", "'", '"', "#"]:
            for sep in ["&&", "|", "||", ";", "`"]:
                PAYLOAD_LIST.append(q_l + sep + "a" + sep + q_r)


def get_open_port():
    results = []
    tmp_port_map = {"1900": False, "5000": False}
    tree = parse("{}/nmap_log.txt".format(LOG_DIR))
    nmap = tree.getroot()
    for host in nmap.iter("host"):
        for ports in host.iter("ports"):
            for port, state in zip(ports.iter("port"), ports.iter("state")):
                port_num = port.attrib.get("portid")
                if port_num in tmp_port_map:
                    tmp_port_map[port_num] = True
                results.append(
                    {
                        "port": port_num,
                        "state": state.attrib.get("state"),
                        "files": [],
                        "uris": [],
                        "params": [],
                        "headers": [],
                    }
                )

    for port in tmp_port_map:
        if not tmp_port_map[port]:
            results.append(
                {
                    "port": port,
                    "state": "unknown",
                    "files": [],
                    "uris": [],
                    "params": [],
                    "headers": [],
                }
            )

    return results


def extract_image():
    os.makedirs(image_dir(), exist_ok=True)
    tarball = "../images/{}.tar.gz".format(IID)
    # The tarball holds an untrusted firmware tree and we may run as root: do not
    # restore owners or permission bits (setuid). GNU tar already rejects ".."
    # and absolute member names.
    res = subprocess.run(["tar", "xzf", tarball, "--no-same-owner", "--no-same-permissions",
                          "-C", image_dir()],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if res.returncode != 0:
        # what was extracted is still tested, but the step is not complete
        fail(EXIT_ERROR, "extracting {} failed: {}".format(tarball, res.stderr.decode(errors="replace").strip()))


def add_names(names, found):
    """Add the found strings to the dict `names` (used as an ordered set)."""
    for name in found:
        if name and len(name) <= MAX_NAME_LENGTH and len(names) < MAX_NAMES:
            names.setdefault(name)


def hnap_set_calls(script):
    r"""What re.findall(r"result_xml.Set\(.*,.*\);", script) returns, in linear time:
    in each line, the text from the first call to the last ");" with a "," between."""
    for line in script.split("\n"):
        call = re.search(r"result_xml.Set\(", line)
        if call is None:
            continue
        end = line.rfind(");")
        if line.find(",", call.end(), max(end, 0)) != -1:
            yield line[call.start():end + 2]


def parse_hnap_set(function_line):
    """(key, value) from a `result_xml.Set("<path>/<key>", "<value>");` line, or
    None when the line (from the firmware's scripts) has another shape."""
    key, sep, value = function_line[15:-2].partition(",")
    if not sep:
        return None
    key = key.strip()
    value = value.strip()
    key = key[key.rfind("/") + 1 : -1]
    # only quoted, non-empty literals
    if len(value) < 3 or value[0] != '"' or value[1] == '"' or value[-1] != '"':
        return None
    return key, value[1:-1]


def get_information():
    # cgibin, fileaccess.cgi in DIR-816L_REVB_FIRMWARE_PATCH_2.06.B09_BETA.ZIP
    uris, params, headers, ssdp_names = {}, {}, {}, {}
    action_map = {}
    hnap_map = {}
    binary_list = []
    param_map = {}

    root = image_dir()
    for filepath in fwscan.find_entries(root, "*cgi*", executable=True):
        binary_list.append(filepath)
        add_names(uris, (cgi if cgi[0] == "/" else "/" + cgi
                         for cgi in fwscan.strings_matching(filepath, CGI_REGEX)))
        add_names(params, (param[1:] if param[0] == "?" else param
                           for param in fwscan.strings_matching(filepath, PARAM_REGEX)))
        add_names(headers, fwscan.strings_matching(filepath, HEADER_REGEX))

    # /htdocs/upnp/ssdpcgi -> /htdocs/cgibin in DIR-816L_REVB_FIRMWARE_PATCH_2.06.B09_BETA.ZIP
    for filepath in fwscan.find_entries(root, "*.cgi"):
        add_names(uris, [filepath[filepath.rfind("/") :]])
    cgi_map = {"uri": list(uris), "param": list(params), "header": list(headers)}

    # get hnap information
    # (was: egrep -r 'soap:Envelope' . | grep -P 'hnap/[A-Za-z0-9]+.xml')
    hnap_rx = re.compile(r"hnap/[A-Za-z0-9]+.xml")
    for filepath, matched in fwscan.grep_lines(root, rb"soap:Envelope"):
        if not hnap_rx.search(filepath + ":" + matched):
            continue
        hnap = "/HNAP1/" + filepath.split("/")[-1][:-4]
        if hnap in hnap_map:
            continue
        try:
            data = fwscan.read_text(filepath)
            # dlink UTF8 data
            if data[:3] == b"\xef\xbb\xbf":
                data = data[3:].decode()
            else:
                data = data.decode()
        except (OSError, UnicodeDecodeError):
            continue                      # one bad file must not abort the analysis
        hnap_map[hnap] = data

    for filename in fwscan.find_entries(root, "*upnp*", ignore_case=False):
        for line in fwscan.iter_strings(filename):
            add_names(ssdp_names, re.findall(UPNP_REGEX, line))
    ssdp_list = list(ssdp_names)

    # TODO: more specify the grep
    for filepath in fwscan.grep_files(root, rb"action=", ignore_case=True):
        if filepath.find(".htm") != -1:
            try:
                soup = BeautifulSoup(readHTML(filepath), "html.parser")
            except Exception:             # unreadable, non-UTF-8 or unparsable file
                continue
        # .asp, .aspx (dlink, netgear)
        elif filepath.find(".asp") != -1:
            if gone(80):
                continue
            response, status_code = send_http_dummy(
                port=80,
                uri="/" + filepath.split("/")[-1],
                method="get",
                need_login=True,
            )
            if status_code == 200:
                response = strip_html_comments(response)
                soup = BeautifulSoup(response.decode(), "html.parser")
            else:
                continue
        else:
            continue

        for form_tag in soup.find_all("form"):
            action = form_tag.get("action")
            method = form_tag.get("method", "get").lower()
            if action in ["/", "", None]:
                continue
            if action[0] != "/":
                action = "/" + action
            param_map = {}
            for input_tag in form_tag.find_all("input"):
                t = input_tag.get("type")
                if t in ["button", "reset"]:
                    continue
                name = input_tag.get("name")
                if not name:
                    if t == "submit":
                        continue
                    name = input_tag.get("id")
                value = input_tag.get("value", "default")
                # value = input_tag.get('value', '')
                if not value or value.find("(") != -1:  # maybe function
                    # if value and value.find('(') != -1: # maybe function
                    value = "default"
                # linksys patch
                if BRAND == "linksys":
                    if name == "submit_button" and value in ["default", ""]:
                        value = filepath.split("/")[-1].split(".")[0]
                    if name == "action" and value == "default":
                        value = "Apply"
                value = value.encode("ascii", "ignore").decode("ascii")
                if value:
                    param_map[name] = value

            if param_map:
                if not action_map.get(action):
                    action_map[action] = []
                for m, p in action_map[action]:
                    if p.get("html_response_return_page", "false") == param_map.get(
                        "html_response_return_page"
                    ):
                        break
                else:
                    action_map[action].append([method, param_map])

    # HNAP key value
    for filepath in fwscan.grep_files(root, rb"result_xml.Set", ignore_case=True):
        scripts = []
        if filepath.find(".htm") != -1:
            try:
                soup = BeautifulSoup(readHTML(filepath), "html.parser")
                for script in soup.find_all("script", type="text/javascript"):
                    scripts.append(script.text)
            except Exception:             # unreadable, non-UTF-8 or unparsable file
                continue
        elif filepath.find(".js") != -1:
            try:
                scripts.append(readHTML(filepath))
            except (OSError, UnicodeDecodeError):
                continue
        else:
            continue

        for script in scripts:
            for function_line in hnap_set_calls(script):
                parsed = parse_hnap_set(function_line)
                if parsed is None:
                    continue
                key, value = parsed
                if key not in key_value_map:
                    if value == "false":
                        value = "true"
                    elif value == "Disable":
                        value = "Enable"
                    elif value == "DENY":
                        value = "ALLOW"
                    key_value_map[key] = value

    print("[*] cgi_map")
    print(cgi_map)

    print("[*] hnap_map")
    for i in hnap_map:
        print(i)
        print(hnap_map[i])

    print("[*] ssdp_list")
    print(ssdp_list)

    print("[*] action_map")
    for i in action_map:
        print(i, action_map[i])

    print("[*] binary_list")
    print(binary_list)

    print("[*] key_value_map")
    print(key_value_map)

    return cgi_map, hnap_map, ssdp_list, action_map


def get_key_value(key):
    # well-known hardcoded-value
    if key == "CAPTCHA":
        return "false"
    elif key.find("Mac") != -1:
        return "11:22:33:44:55:66"
    elif key.find("IPv6Address") != -1:
        return "2001::1"
    # not mac address or IPv6 address
    elif key.endswith("Address") or key.endswith("IP"):
        return TARGET
    # dlink HNAP default password
    elif key == "AdminPassword":
        return "admin"
    # make login fail
    elif key == "ChangePassword":
        return "false"
    elif key in key_value_map:
        return key_value_map[key]
    else:
        return "default"


def clear_image():
    shutil.rmtree(image_dir(), ignore_errors=True)


MAX_INDEX_DIGITS = 18  # real indices are tiny; longer digit runs are guest garbage


def parse_execve_index(line, dummy_length):
    """Index encoded as d34d<digits> in a serial-log line, reduced to <=
    dummy_length by dropping trailing digits; None if the line has no usable
    marker. The log is written by the (untrusted) guest."""
    m = re.search("d34d([0-9]+)", line, re.IGNORECASE)
    if m is None or len(m.group(1)) > MAX_INDEX_DIGITS:
        return None
    num = int(m.group(1))
    while num > dummy_length:
        num = num // 10
    return num


def serial_log():
    return os.path.join(WORK_DIR, "qemu.final.serial.log")


def serial_log_size():
    try:
        return os.path.getsize(serial_log())
    except OSError:
        return 0


def get_execve_log(dummy_length, last=False):
    """Indices of the probes of this step whose marker reached a command line. What
    was logged before the step (boot, an earlier step) does not count. `last`: also
    look at a last line without its end (the guest died)."""
    execve_list = []
    for _, line in fwscan.log_lines(serial_log(), STATE.log_start, last):
        if "[ANALYZE]" not in line or "d34d" not in line.lower():
            continue
        num = parse_execve_index(line, dummy_length)
        marker = re.search(r"d34d(?:[0-9]+|\Z)", line, re.IGNORECASE)
        if marker and marker.end() == len(line) and (num is None or 0 < num * 10 < dummy_length):
            # d34d1 can be the beginning of d34d12: no finding, unless no such probe was sent
            if last:
                print("[*] the serial log breaks off after {!r}: a probe reached a command line, "
                      "but which one is not known".format(marker.group()[:40]))
            continue
        if num is None:
            continue

        if num not in execve_list:
            execve_list.append(num)

    return execve_list


# One crash as the FirmAE kernels log it (print-fatal-signals=1): this line, then the
# program's name and its registers, all with a kernel time stamp.
CRASH_REGEX = re.compile(r"(?:(\S{1,16})/\d+: )?potentially unexpected fatal signal (\d{1,3})\.")
COMM_REGEX = re.compile(r"\bComm: (\S.{0,15}?) (?:Not t|T)ainted")
KERNEL_REGEX = re.compile(r"\[ *\d+\.\d+\] ")
REGISTER_REGEX = re.compile(r"\b[0-9a-f]{8}\b")
CRASH_LINES = 40

# these carry the d34d marker in both modes, never the long buffer
NO_BUFFER = ("hnap_header", "cookie")


def get_crash_log(last=False):
    """[log offset, program, signal, register values] of every program that a
    signal ended since the step began."""
    crash_list = []
    left = 0
    for offset, line in fwscan.log_lines(serial_log(), STATE.log_start, last):
        m = CRASH_REGEX.search(line) if "fatal signal" in line else None
        if m:
            crash_list.append([offset, m.group(1) or "?", int(m.group(2)), set()])
            left = CRASH_LINES
        elif left > 0:
            left -= 1
            if KERNEL_REGEX.match(line):
                m = COMM_REGEX.search(line)
                if m:
                    crash_list[-1][1] = m.group(1)
                crash_list[-1][3].update(REGISTER_REGEX.findall(line))
    return crash_list


def buffer_words(idx):
    """Every four bytes in a row of makebuf(idx), as a register shows them (both byte orders)."""
    data = makebuf(idx)[:11].encode()
    words = [data[i : i + 4] for i in range(8)]
    return {w.hex() for w in words} | {w[::-1].hex() for w in words}


def report_crashes(dummy_list, last=False):
    """Print the findings of the bof step that are not printed yet. A crash counts only
    if the registers hold bytes of the buffer that was sent last (or of the one before,
    the log can be late): programs of an emulated firmware also crash on their own.
    Returns those others, (program, signal) -> count."""
    others = collections.Counter()
    # half of the registers can point to the wrong one of the two probes. A crash that was
    # not in the log before the last probe waits: its other lines may still be coming
    complete = STATE.log_ends[-2] if len(STATE.log_ends) > 1 else 0
    for offset, program, number, registers in get_crash_log(last):
        if offset in STATE.found or not last and offset >= complete:
            continue
        latest = min(bisect.bisect_right(STATE.log_ends, offset), len(dummy_list) - 1)
        with_buffer = (i for i in range(latest, -1, -1) if dummy_list[i][0] not in NO_BUFFER)
        matches = [(len(registers & buffer_words(i)), i) for i in itertools.islice(with_buffer, 2)]
        count, idx = max(matches, default=(0, 0))
        if count:
            STATE.found.append(offset)
            print("[+] {}".format(dummy_list[idx]))
            print("signal {} ended {!r}; its registers hold bytes of this probe".format(number, program))
        else:
            others[program, number] += 1
    return others


def report_findings(dummy_list, last=False):
    """Print the findings that are not printed yet. The guest may still be writing the
    log; what is not complete waits for the next report, or for the `last` one."""
    STATE.next_report = time.monotonic() + REPORT_INTERVAL
    if MODE == "bof":
        others = report_crashes(dummy_list, last)
        if last:
            for (program, number), count in others.items():
                print("[*] signal {} ended {!r} ({} times), no sign that a probe did it".format(number, program, count))
            if not STATE.found:
                print("[*] no probe of this step is confirmed: no crash with bytes of a probe in the serial log")
        return
    for idx in get_execve_log(len(dummy_list), last):
        # d34d<N> with N == len is not a sent probe
        if 0 <= idx < len(dummy_list) and idx not in STATE.found:
            STATE.found.append(idx)
            print("[+] {}".format(dummy_list[idx]))


# failures that mean "no answer" for the fuzzer (HTTPException: garbage reply)
NET_ERRORS = login.NET_ERRORS


def note_answer(port, answered):
    now = time.monotonic()
    if answered:
        STATE.failures[port] = 0
        STATE.answered.add(port)
    else:
        if not STATE.failures.get(port):
            # it can have left right after the request before this one
            STATE.silent_since[port] = max(STATE.last_request, now - login.MAX_TIME)
        STATE.failures[port] = STATE.failures.get(port, 0) + 1
    STATE.last_request = now


def status_of(r, uri):
    """Status code of an answer; one that broke off is never a success, but the port answers."""
    if not login.broken(r):
        return r.status_code
    print("[-] broken answer from {}: status {}, {}".format(uri, r.status_code, login.broken(r)))
    return r.status_code if r.status_code >= 400 else 503


def login_refused(uri):
    """Without this line a step that tested nothing behind the login looks complete."""
    global SESSION
    if not STATE.login_refused:
        STATE.login_refused = True
        print("[-] {} still asks for a login after ours (login type {!r}, brand {!r}); said once".format(
            uri, LOGIN_TYPE, BRAND))
    if LOGIN_TYPE == "connction error":
        SESSION = None      # there was no login: try again with the next probe


def answers(port):
    """Whether the port takes a connection and, a web port, also sends something."""
    try:
        with login.time_limit(), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(10.0)
            sock.connect((TARGET, port))
            if port not in WEB_PORTS:
                return True
            sock.send("GET / HTTP/1.0\r\nHost: {}\r\n\r\n".format(TARGET).encode())
            return sock.recv(1) != b""
    except NET_ERRORS:
        return False


def gone(port):
    """True when nothing more must be sent to the port: it stopped answering, or the
    step must end. Waits for a server that is being restarted."""
    if STATE.stopped or STATE.target_gone or port in STATE.lost:
        return True
    if STATE.failures.get(port, 0) < MAX_FAILURES:
        return False
    if port not in STATE.answered:
        STATE.lost.add(port)
        print("[*] port {} never answered, no more probes for it".format(port))
        return True
    end = STATE.silent_since[port] + RESTART_WAIT
    print("[*] port {}: {} requests without an answer, waiting up to {} s for it".format(
        port, STATE.failures[port], max(0, round(end - time.monotonic()))))
    while not answers(port):
        if STATE.stopped:
            return True
        if time.monotonic() >= end:
            STATE.lost.add(port)
            fail(EXIT_UNREACHABLE, "port {} does not answer any more, its other probes are not sent".format(port))
            others = sorted(STATE.answered - STATE.lost)
            if not any(answers(other) for other in others) and not STATE.stopped:
                STATE.target_gone = True      # do not wait for each of them, too
                print("[-] no other port answers either: the target is gone, the step ends here")
            return True
        time.sleep(2)
    STATE.failures[port] = 0
    return False


def sent(dummy_list, dummy_info):
    """Record a probe; its index in the list is the number that it carried. True
    when its port gets no further probes."""
    dummy_list.append(dummy_info)
    STATE.log_ends.append(serial_log_size())
    # run_mode.sh kills the tools when the guest stays away: print what was found
    # before we wait for it, and now and then (UDP probes do not notice)
    if STATE.failures.get(dummy_info[1], 0) >= MAX_FAILURES or time.monotonic() >= STATE.next_report:
        report_findings(dummy_list)
    return gone(dummy_info[1])


def send_packet(port, packet):
    answered = False
    try:
        with login.time_limit(), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(5.0)
            sock.connect((TARGET, port))
            answered = port not in WEB_PORTS      # other services need not answer HTTP
            # surrogateescape: file names of the firmware need not be UTF-8
            sock.send(packet.encode("utf-8", "surrogateescape"))
            data = sock.recv(1024 * 1024)
        answered = True
        time.sleep(0.01)
        return data
    except NET_ERRORS:
        return b""
    finally:
        note_answer(port, answered)


def send_udp_packet(port, packet):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(packet.encode(), (TARGET, port))
    except NET_ERRORS as e:
        print("[-] udp send to port {} failed: {}".format(port, e))
    time.sleep(0.1)  # because it doesn't return


def send_soap_dummy(port, uri, param, payload, header):
    host = TARGET + ":" + str(port)
    post_data = param + payload
    packet = SOAP_PACKET.format(
        uri=uri,
        param=param,
        payload=payload,
        host=host,
        length=str(len(post_data)),
        body=post_data,
        header=header,
    )
    send_packet(port, packet)


def send_hnap_dummy(port, hnap, data="", header="", need_login=False):
    headers = requests.utils.default_headers()
    headers["Origin"] = "http://" + TARGET
    headers["SOAPACTION"] = '"http://purenetworks.com{}"'.format(hnap)
    headers["Accept"] = "text/xml"
    headers["Referer"] = "http://" + TARGET + "/info/Login.html"
    headers[
        "User-Agent"
    ] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"

    headers["Content-Type"] = "text/xml; charset=UTF-8"
    headers["X-Requested-With"] = "XMLHttpRequest"

    global LOGIN_TYPE, SESSION
    may_be_expired = need_login and SESSION is not None
    while True:
        try:
            if need_login:
                if not SESSION:
                    LOGIN_TYPE, SESSION = login.get_session(BRAND, TARGET)
                if LOGIN_TYPE == "dlink_hnap":
                    headers["HNAP_AUTH"] = login.HNAP_AUTH(
                        hnap.split("/")[-1], login.PRIVATE_KEY
                    )
            r = login.request(
                "post",
                "http://{}:{}/HNAP1/".format(TARGET, port),
                SESSION if need_login else None,
                headers=headers,
                data=data.encode(),
            )
            response = r.text.encode()
        except NET_ERRORS:
            note_answer(port, False)
            return b"", 503
        note_answer(port, True)
        status_code = status_of(r, hnap)
        # DIR-868L answers a wrong signature, also after its session timeout, with a
        # redirect to the page in our Referer; login.request follows it on port 80
        if response[9:12] == b"401" or any(
            url.endswith("/info/Login.html") for url in (r.url, r.headers.get("Location", ""))
        ):
            status_code = 401
        if not may_be_expired or status_code != 401 and not login.broken(r):
            if need_login and status_code == 401:
                login_refused(hnap)
            return response, status_code
        SESSION = None               # log in again, once
        may_be_expired = False


def send_ssdp_dummy(port, st):
    packet = SSDP_PACKET.format(st=st)
    send_udp_packet(port, packet)


def send_http_dummy(port, uri, method, headers=None, params=None, need_login=False):
    global SESSION, LOGIN_TYPE
    if method not in ("get", "post"):
        return b"", 503
    # no Content-Type: requests sets the one of a form when it sends params as the body
    headers = dict(headers or {})
    headers[
        "User-Agent"
    ] = "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; Touch; rv:11.0) like Gecko"
    headers["Referer"] = "http://{}/".format(TARGET)
    may_be_expired = need_login and SESSION is not None
    while True:
        try:
            if need_login and not SESSION:
                LOGIN_TYPE, SESSION = login.get_session(BRAND, TARGET)
            r = login.request(
                method,
                "http://{}:{}{}".format(TARGET, port, uri),
                SESSION if need_login else None,
                headers=headers,
                **{"params" if method == "get" else "data": params or {}}
            )
            data = r.text.encode()
        except NET_ERRORS:
            note_answer(port, False)
            return b"", 503
        note_answer(port, True)
        status_code = status_of(r, uri)

        # leave this field blank = leave blank on belkin
        # user_page.asp on dlink
        # login.htm, login.ccp for trendnet
        if (
            data.find(b"leave this field blank") == -1
            and data.find(b"user_page.asp") == -1
            and data.find(b"location.replace('login.htm')") == -1
            and data.find(b"login.ccp") == -1
        ):
            if need_login and status_code == 401:
                login_refused(uri)
            return data, status_code
        # still the login page: the login failed, or a session that an earlier
        # request opened has expired. Only the second is worth one more login.
        if need_login and LOGIN_TYPE != "unknown":
            SESSION = None
            if may_be_expired:
                may_be_expired = False
                continue
        if need_login:
            login_refused(uri)
        return data, 401


def get_hnap_reqs(template, idx):
    """One request per empty element of the template, with the probe idx, idx + 1, ...
    in it and usual values in the others. One at a time: a template of the firmware
    can have thousands of elements."""
    template_list = template.split("></")

    for tested in range(len(template_list) - 1):
        data = ""
        for cur_idx, string in enumerate(template_list[:-1]):
            data += string + ">"
            if cur_idx != tested:
                data += get_key_value(string[string.rfind("<") + 1 :])
            elif MODE == "bof":
                data += makebuf(idx + tested)
            elif MODE == "ci":
                data += "d34d" + str(idx + tested)
            data += "</"
        yield data + template_list[-1]


def fuzz(dummy_info):
    # TODO: resend when fail
    port = dummy_info[1]
    if dummy_info[0] == "soap_param":
        for payload in PAYLOAD_LIST:
            if gone(port):
                return
            send_soap_dummy(port, dummy_info[2], dummy_info[3], payload, "")
            time.sleep(1)
    elif dummy_info[0] == "soap_header":
        for payload in PAYLOAD_LIST:
            if gone(port):
                return
            send_soap_dummy(
                port,
                dummy_info[2],
                "",
                "",
                "{} {}\n".format(dummy_info[3], payload),
            )
            time.sleep(1)
    elif dummy_info[0] == "hnap_header":
        for payload in PAYLOAD_LIST:
            if gone(port):
                return
            send_hnap_dummy(port=port, hnap=dummy_info[2] + "/" + payload)
    elif dummy_info[0] == "hnap_data":
        for payload in PAYLOAD_LIST:
            if gone(port):
                return
            # not str.format: the template is the firmware's and may contain braces
            data = dummy_info[3].replace("{payload}", payload)
            response, status_code = send_hnap_dummy(
                port=port,
                hnap=dummy_info[2],
                data=data,
                need_login=dummy_info[4],
            )
            if (
                response.find(b">OK<") == -1
                and response.find(b">SUCCESS<") == -1
                and response.find(b">REBOOT<") == -1
            ):
                time.sleep(10)
                continue
            print("[+] ok")
            print(data)
            time.sleep(10)
    elif dummy_info[0] == "ssdp":
        for payload in PAYLOAD_LIST:
            if gone(port):
                return
            send_ssdp_dummy(port, dummy_info[2] + payload)
    elif dummy_info[0] == "cookie":
        for payload in PAYLOAD_LIST:
            if gone(port):
                return
            send_http_dummy(
                port=port,
                method="get",
                uri="/",
                headers={"Cookie": dummy_info[2] + payload},
            )
    elif dummy_info[0] == "action":
        for payload in PAYLOAD_LIST:
            if gone(port):
                return
            # a copy: the other probes of this form use the same dict
            params = dict(dummy_info[4])
            params[dummy_info[5]] = payload
            response, status_code = send_http_dummy(
                port=port,
                method=dummy_info[2],
                uri=dummy_info[3],
                params=params,
                need_login=dummy_info[6],
            )
            if status_code == 401:
                response, status_code = send_http_dummy(
                    port=port,
                    method=dummy_info[2],
                    uri=dummy_info[3],
                    params=params,
                    need_login=True,
                )
            if status_code == 200:
                print("[+] ok")
            else:
                print("[-] response error {} {}".format(status_code, dummy_info[3]))
            print(response)
            time.sleep(5)
    else:
        print("unknown dummy info")


def send_dummy(infos, cgi_map, hnap_map, ssdp_list, action_map):
    dummy_list = []
    for info in infos:
        print("[*] test " + info["port"])
        port = int(info["port"])
        if not gone(port):
            probe_port(port, dummy_list, cgi_map, hnap_map, ssdp_list, action_map)
        if STATE.stopped or STATE.target_gone:
            break

    return dummy_list


def probe_port(port, dummy_list, cgi_map, hnap_map, ssdp_list, action_map):
    """Send every probe for this port; ends early when the port is gone."""
    global SESSION
    if port in WEB_PORTS:
        for hnap in hnap_map:
            # SetUSBStorageSettings crash in DIR822B1_FW202KRb06
            if hnap in [
                "/HNAP1/Reboot",
                "/HNAP1/SetInternetProfileAlpha",
                "/HNAP1/SetUSBStorageSettings",
            ]:
                continue

            # dlink hnap CVE-2015-2051
            send_hnap_dummy(port=port, hnap=hnap + "/d34d" + str(len(dummy_list)))
            if sent(dummy_list, ["hnap_header", port, hnap]):
                return

            # send hnap data signature
            for data in get_hnap_reqs(hnap_map[hnap], len(dummy_list)):
                response, status_code = send_hnap_dummy(
                    port=port, hnap=hnap, data=data
                )
                print(
                    "[*] send {} signature without login {}".format(
                        hnap, datetime.datetime.now()
                    )
                )
                need_login = status_code == 401
                if need_login:
                    response, status_code = send_hnap_dummy(
                        port=port, hnap=hnap, data=data, need_login=True
                    )
                    print(
                        "[*] send {} signature with login {}".format(
                            hnap, datetime.datetime.now()
                        )
                    )

                    if (
                        response.find(b">OK<") != -1
                        or response.find(b">SUCCESS<") != -1
                        or response.find(b">REBOOT<") != -1
                    ):
                        time.sleep(9)
                    else:  # login failed clear the session
                        SESSION = None
                elif status_code == 200:
                    print("[+] info leak {} with no authentication".format(hnap))
                else:
                    print("[-] response error {}".format(hnap))

                time.sleep(1)
                print(data)
                print(response)

                # for the payload test
                if sent(
                    dummy_list,
                    [
                        "hnap_data",
                        port,
                        hnap,
                        data.replace("d34d" + str(len(dummy_list)), "{payload}"),
                        need_login,
                    ],
                ):
                    return

        for uri in action_map:
            # trendnet TEW-651BR_2.x_, TEW-652BRP_3.04B01, TEW-652BRU_1.00b12 login
            if uri in ["/login.ccp", "/fwupgrade.ccp"]:
                continue

            for method, params in action_map[uri]:
                # changed account info in get_set.ccp, login.htm
                # unknown crash in time.htm trendnet
                if params.get("nextPage", "default") in ["login.htm", "time.htm"]:
                    continue
                for key in params:
                    original = params[key]
                    if MODE == "bof":
                        params[key] = makebuf(len(dummy_list))
                    elif MODE == "ci":
                        params[key] = "d34d" + str(len(dummy_list))
                    response, status_code = send_http_dummy(
                        port=port, method=method, uri=uri, params=params
                    )

                    need_login = status_code == 401
                    if need_login:
                        response, status_code = send_http_dummy(
                            port=port,
                            method=method,
                            uri=uri,
                            params=params,
                            need_login=True,
                        )

                        print(
                            "[*] send {} signature {}".format(
                                uri, datetime.datetime.now()
                            )
                        )
                        time.sleep(9)
                    elif status_code == 200:
                        print("[+] info leak {} with no authentication".format(uri))
                    else:
                        print("[-] response error {}".format(uri))

                    print(params)
                    print(response)
                    time.sleep(1)
                    params[key] = original
                    if sent(
                        dummy_list, ["action", port, method, uri, params, key, need_login]
                    ):
                        return

        # cookie command injection
        send_http_dummy(
            port=port,
            method="get",
            uri="/",
            headers={"Cookie": "i:d34d" + str(len(dummy_list))},
        )
        if sent(dummy_list, ["cookie", port, "i:"]):
            return

    # if info['port'] == '49152': # dlink soap.cgi CVE2018-6530
    if port not in [23, 22, 53, 443, 1900, 5000]:
        for uri in cgi_map["uri"]:
            for param in cgi_map["param"]:
                idx = len(dummy_list)
                if MODE == "bof":
                    send_soap_dummy(port, uri, param, makebuf(idx), "")
                elif MODE == "ci":
                    send_soap_dummy(port, uri, param, "d34d" + str(idx), "")
                print("[*] send {} param signature {}".format(uri, idx + 1))
                print(param)
                time.sleep(1)
                if sent(dummy_list, ["soap_param", port, uri, param]):
                    return

            for header in cgi_map["header"]:
                idx = len(dummy_list)
                if MODE == "bof":
                    send_soap_dummy(
                        port, uri, "", "", "{} {}\n".format(header, makebuf(idx))
                    )
                elif MODE == "ci":
                    send_soap_dummy(
                        port, uri, "", "", "{} d34d{}\n".format(header, idx)
                    )
                print("[*] send {} header signature {}".format(uri, idx + 1))
                print(header)
                time.sleep(1)
                if sent(dummy_list, ["soap_header", port, uri, header]):
                    return

    # dir_300_645_815_upnp_rce
    # 1900 for dlink, 5000 for netgear
    if port in [1900, 5000]:
        for ssdp in ssdp_list:
            idx = len(dummy_list)
            if MODE == "bof":
                send_ssdp_dummy(port, ssdp + makebuf(idx))
            elif MODE == "ci":
                send_ssdp_dummy(port, ssdp + "d34d" + str(idx))
            if sent(dummy_list, ["ssdp", port, ssdp]):
                return
        time.sleep(1)


def main():
    """The exit code of the step: 0 only if all of it was run."""
    preprocess()
    STATE.log_start = serial_log_size()
    try:
        infos = get_open_port()
    except (OSError, ParseError) as e:
        fail(EXIT_ERROR, "no usable nmap report, nothing was tested: {}".format(e))
        return STATE.exit_code
    print("[*] ports info")
    print(infos)
    STATE.answered.update(int(info["port"]) for info in infos if info.get("state") == "open")

    if infos:
        try:
            extract_image()
            cgi_map, hnap_map, ssdp_list, action_map = get_information()
        finally:
            clear_image()   # never leave the extracted firmware tree behind

        dummy_list = send_dummy(infos, cgi_map, hnap_map, ssdp_list, action_map)
        if not STATE.lost:      # else we have already waited
            time.sleep(10)      # the log can be late
        report_findings(dummy_list, last=True)

        if MODE != "bof":
            for idx in STATE.found:
                print("[*] payloads for {}".format(dummy_list[idx]))
                fuzz(dummy_list[idx])

    if not STATE.answered:
        fail(EXIT_UNREACHABLE, "nmap found no open TCP port and none answered: the target was not tested")
    if STATE.stopped:
        fail(EXIT_TIMEOUT, "ended by SIGTERM (time limit of the step): not everything was tested")
    return STATE.exit_code


def stop(signum, frame):
    """The running request ends now and the loops at the next probe (gone), so that
    the findings are still written."""
    STATE.stopped = True
    login.cancel(frame)


if __name__ == "__main__":
    argc = len(sys.argv)
    if argc != 7:
        print("usage: fuzzer.py [mode] [brand] [iid] [target] [work_dir] [log_dir]")
        sys.exit(EXIT_ERROR)

    MODE = sys.argv[1]
    BRAND = sys.argv[2]
    IID = sys.argv[3]
    TARGET = sys.argv[4]
    WORK_DIR = sys.argv[5]
    LOG_DIR = sys.argv[6]

    # names from the firmware need not be valid text for the log; line by line, so that
    # a SIGKILL does not take the findings with it
    sys.stdout.reconfigure(errors="backslashreplace", line_buffering=True)
    signal.signal(signal.SIGTERM, stop)
    sys.exit(main())
