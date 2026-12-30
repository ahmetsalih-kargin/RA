"""Read and safely update `firmae.config` without breaking shell logic or comments."""

import contextlib
import os
import re
import tempfile
import threading

from .security import replace_file

# One change at a time: each one reads the file, edits the text and writes it back.
# Readers too: Windows does not replace a file that somebody has open.
_LOCK = threading.RLock()

BOOL_KEYS = (
    "FIRMAE_BOOT",
    "FIRMAE_NET",
    "FIRMAE_NVRAM",
    "FIRMAE_KERNEL",
    "FIRMAE_ETC",
)

INT_KEYS = (
    "TIMEOUT",
    "CHECK_TIMEOUT",
)
# the values of one FIRMAE_ETC branch, whichever is active (read_config names them so)
BRANCH_SUFFIXES = {True: "_ETC_TRUE", False: "_ETC_FALSE"}

# Line patterns for the editable top-level assignments in firmae.config
_BOOL_LINE_RE = re.compile(r"^([ \t]*)(FIRMAE_(?:BOOT|NET|NVRAM|KERNEL|ETC))=(true|false)([ \t]*(?:#.*)?)$")
_TIMEOUT_LINE_RE = re.compile(r"^([ \t]*)(TIMEOUT|CHECK_TIMEOUT)=([0-9]+)([ \t]*(?:#.*)?)$")
_PSQL_IP_RE = re.compile(r"^([ \t]*)PSQL_IP=([0-9A-Za-z._:-]+)([ \t]*(?:#.*)?)$")

# Safe IP/hostname validation
_HOST_RE = re.compile(r"^[0-9A-Za-z._:-]{1,64}$")


def config_path(root):
    return os.path.join(root, "firmae.config")


def read_config(root):
    """Parse key editable settings directly from `firmae.config` (works on Windows and Linux)."""
    path = config_path(root)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"firmae.config not found at {path}")

    with _LOCK, open(path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()

    booleans = {k: True for k in BOOL_KEYS}
    # firmae.config has two branches: if (${FIRMAE_ETC}) ... else ...
    timeouts_etc_true = {"TIMEOUT": 360, "CHECK_TIMEOUT": 360}
    timeouts_etc_false = {"TIMEOUT": 60, "CHECK_TIMEOUT": 60}
    psql_ip_host = "127.0.0.1"
    psql_ip_docker = "172.17.0.1"

    in_etc_if = False
    in_etc_else = False
    in_docker_if = False
    in_docker_else = False

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        stripped = line.strip()

        m_bool = _BOOL_LINE_RE.match(line)
        if m_bool:
            booleans[m_bool.group(2)] = m_bool.group(3) == "true"
            continue

        if stripped.startswith("if (${FIRMAE_ETC})"):
            in_etc_if = True
            in_etc_else = False
            continue
        if in_etc_if and stripped == "else":
            in_etc_if = False
            in_etc_else = True
            continue
        if (in_etc_if or in_etc_else) and stripped == "fi":
            in_etc_if = False
            in_etc_else = False
            continue

        if 'if [ -n "${FIRMAE_DOCKER-}" ]' in stripped:
            in_docker_if = True
            in_docker_else = False
            continue
        if in_docker_if and stripped == "else":
            in_docker_if = False
            in_docker_else = True
            continue
        if (in_docker_if or in_docker_else) and stripped == "fi":
            in_docker_if = False
            in_docker_else = False
            continue

        m_to = _TIMEOUT_LINE_RE.match(line)
        if m_to:
            key, val = m_to.group(2), int(m_to.group(3))
            if in_etc_if:
                timeouts_etc_true[key] = val
            elif in_etc_else:
                timeouts_etc_false[key] = val
            continue

        m_ip = _PSQL_IP_RE.match(line)
        if m_ip:
            if in_docker_if:
                psql_ip_docker = m_ip.group(2)
            elif in_docker_else:
                psql_ip_host = m_ip.group(2)

    active_timeouts = timeouts_etc_true if booleans["FIRMAE_ETC"] else timeouts_etc_false
    return {
        "FIRMAE_BOOT": booleans["FIRMAE_BOOT"],
        "FIRMAE_NET": booleans["FIRMAE_NET"],
        "FIRMAE_NVRAM": booleans["FIRMAE_NVRAM"],
        "FIRMAE_KERNEL": booleans["FIRMAE_KERNEL"],
        "FIRMAE_ETC": booleans["FIRMAE_ETC"],
        "TIMEOUT": active_timeouts["TIMEOUT"],
        "CHECK_TIMEOUT": active_timeouts["CHECK_TIMEOUT"],
        "TIMEOUT_ETC_TRUE": timeouts_etc_true["TIMEOUT"],
        "CHECK_TIMEOUT_ETC_TRUE": timeouts_etc_true["CHECK_TIMEOUT"],
        "TIMEOUT_ETC_FALSE": timeouts_etc_false["TIMEOUT"],
        "CHECK_TIMEOUT_ETC_FALSE": timeouts_etc_false["CHECK_TIMEOUT"],
        "PSQL_IP": psql_ip_host,
        "PSQL_IP_DOCKER": psql_ip_docker,
    }


def _write_config(path, text):
    """Replace the file in one step, so that a run never reads half of it. The new file
    has a name of its own: with a fixed one, two writers can leave an empty config."""
    old = os.stat(path)
    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".firmae.config.", suffix=".tmp")
    try:
        with open(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        with contextlib.suppress(OSError):            # /mnt/c may not know modes and owners
            os.chmod(tmp_path, old.st_mode & 0o7777)  # mkstemp: readable for the owner only
            if hasattr(os, "chown"):                  # the panel may run with sudo
                os.chown(tmp_path, old.st_uid, old.st_gid)
        replace_file(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def update_config(root, updates):
    """Validate and atomically update editable assignments in `firmae.config`."""
    if not isinstance(updates, dict):
        raise ValueError("Payload must be a JSON object")
    with _LOCK:
        return _update_config(root, updates)


def _update_config(root, updates):
    path = config_path(root)
    if not os.path.isfile(path) or os.path.islink(path):
        raise FileNotFoundError("firmae.config not found or is a symlink")

    current = read_config(root)

    # Validate booleans
    new_bools = {}
    for key in BOOL_KEYS:
        if key in updates:
            val = updates[key]
            if not isinstance(val, bool):
                raise ValueError(f"{key} must be a boolean")
            new_bools[key] = val
        else:
            new_bools[key] = current[key]

    # Validate timeouts. TIMEOUT means the FIRMAE_ETC branch that is active afterwards,
    # TIMEOUT_ETC_TRUE and TIMEOUT_ETC_FALSE name the branch themselves.
    etc_active = new_bools["FIRMAE_ETC"]
    new_timeouts = {etc: {key: current[key + suffix] for key in INT_KEYS}
                    for etc, suffix in BRANCH_SUFFIXES.items()}

    def seconds(name):
        val = updates[name]
        if isinstance(val, bool) or not isinstance(val, int) or not (10 <= val <= 86400):
            raise ValueError(f"{name} must be an integer between 10 and 86400")
        return val

    for key in INT_KEYS:
        # Together with a switched FIRMAE_ETC, the other branch's own value was only
        # carried over from the display: 360 must not replace the 60 of this branch.
        if key in updates and (seconds(key) != current[key] or etc_active == current["FIRMAE_ETC"]):
            new_timeouts[etc_active][key] = seconds(key)
        for etc, suffix in BRANCH_SUFFIXES.items():
            if key + suffix in updates:
                new_timeouts[etc][key] = seconds(key + suffix)

    new_psql_ip = current["PSQL_IP"]
    if "PSQL_IP" in updates:
        val = str(updates["PSQL_IP"]).strip()
        if not _HOST_RE.fullmatch(val):
            raise ValueError("Invalid PSQL_IP value")
        new_psql_ip = val

    # Only the assignments change: line ends and bytes that are not UTF-8 stay as they are
    with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
        old_lines = f.read().split("\n")
    out_lines = []          # one for each old line, without a "\r" at the end

    in_etc_if = False
    in_etc_else = False
    in_docker_if = False
    in_docker_else = False

    for line in (old.removesuffix("\r") for old in old_lines):
        stripped = line.strip()

        m_bool = _BOOL_LINE_RE.match(line)
        if m_bool:
            indent, key, _, tail = m_bool.groups()
            val_str = "true" if new_bools[key] else "false"
            out_lines.append(f"{indent}{key}={val_str}{tail}")
            continue

        if stripped.startswith("if (${FIRMAE_ETC})"):
            in_etc_if = True
            in_etc_else = False
            out_lines.append(line)
            continue
        if in_etc_if and stripped == "else":
            in_etc_if = False
            in_etc_else = True
            out_lines.append(line)
            continue
        if (in_etc_if or in_etc_else) and stripped == "fi":
            in_etc_if = False
            in_etc_else = False
            out_lines.append(line)
            continue

        if 'if [ -n "${FIRMAE_DOCKER-}" ]' in stripped:
            in_docker_if = True
            in_docker_else = False
            out_lines.append(line)
            continue
        if in_docker_if and stripped == "else":
            in_docker_if = False
            in_docker_else = True
            out_lines.append(line)
            continue
        if (in_docker_if or in_docker_else) and stripped == "fi":
            in_docker_if = False
            in_docker_else = False
            out_lines.append(line)
            continue

        m_to = _TIMEOUT_LINE_RE.match(line)
        if m_to:
            indent, key, _, tail = m_to.groups()
            if in_etc_if:
                out_lines.append(f"{indent}{key}={new_timeouts[True][key]}{tail}")
                continue
            if in_etc_else:
                out_lines.append(f"{indent}{key}={new_timeouts[False][key]}{tail}")
                continue

        m_ip = _PSQL_IP_RE.match(line)
        if m_ip and in_docker_else:
            indent, _, tail = m_ip.groups()
            out_lines.append(f"{indent}PSQL_IP={new_psql_ip}{tail}")
            continue

        out_lines.append(line)

    _write_config(path, "\n".join(new + ("\r" if old.endswith("\r") else "")
                                  for new, old in zip(out_lines, old_lines)))

    return read_config(root)
