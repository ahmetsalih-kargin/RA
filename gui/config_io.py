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
_PSQL_IP_RE = re.compile(r"^([ \t]*)(PSQL_IP)=([0-9A-Za-z._:-]+)([ \t]*(?:#.*)?)$")

# Safe IP/hostname validation
_HOST_RE = re.compile(r"^[0-9A-Za-z._:-]{1,64}$")


def config_path(root):
    return os.path.join(root, "firmae.config")


def _assignments(lines):
    """For each line (name, match): the setting that it assigns, named as in read_config(),
    and its indent, variable, value and tail. The name is None for any other line."""
    etc = docker = None         # True in the first branch of that `if`, False after its `else`
    for line in lines:
        name, stripped = None, line.strip()
        if match := _BOOL_LINE_RE.match(line):
            name = match.group(2)
        elif stripped.startswith("if (${FIRMAE_ETC})"):
            etc = True
        elif etc and stripped == "else":
            etc = False
        elif etc is not None and stripped == "fi":
            etc = None
        elif 'if [ -n "${FIRMAE_DOCKER-}" ]' in stripped:
            docker = True
        elif docker and stripped == "else":
            docker = False
        elif docker is not None and stripped == "fi":
            docker = None
        elif match := _TIMEOUT_LINE_RE.match(line):
            if etc is not None:
                name = match.group(2) + BRANCH_SUFFIXES[etc]
        elif match := _PSQL_IP_RE.match(line):
            if docker is not None:
                name = "PSQL_IP_DOCKER" if docker else "PSQL_IP"
        yield name, match


def read_config(root):
    """Parse key editable settings directly from `firmae.config` (works on Windows and Linux)."""
    path = config_path(root)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"firmae.config not found at {path}")

    with _LOCK, open(path, "r", encoding="utf-8", errors="replace") as f:
        lines = [line.rstrip("\r\n") for line in f]

    cfg = {k: True for k in BOOL_KEYS}
    cfg.update(TIMEOUT_ETC_TRUE=360, CHECK_TIMEOUT_ETC_TRUE=360,
               TIMEOUT_ETC_FALSE=60, CHECK_TIMEOUT_ETC_FALSE=60,
               PSQL_IP="127.0.0.1", PSQL_IP_DOCKER="172.17.0.1")
    for name, match in _assignments(lines):
        if name in BOOL_KEYS:
            cfg[name] = match.group(3) == "true"
        elif name:
            cfg[name] = match.group(3) if name.startswith("PSQL_IP") else int(match.group(3))
    for key in INT_KEYS:        # those of the active branch
        cfg[key] = cfg[key + BRANCH_SUFFIXES[cfg["FIRMAE_ETC"]]]
    return cfg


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

    wanted = dict(current)              # setting -> value, for every line that sets it
    del wanted["PSQL_IP_DOCKER"]        # not edited here: its lines stay as they are

    # Validate booleans
    for key in BOOL_KEYS:
        if key in updates:
            if not isinstance(updates[key], bool):
                raise ValueError(f"{key} must be a boolean")
            wanted[key] = updates[key]

    # Validate timeouts. TIMEOUT means the FIRMAE_ETC branch that is active afterwards,
    # TIMEOUT_ETC_TRUE and TIMEOUT_ETC_FALSE name the branch themselves.
    etc_active = wanted["FIRMAE_ETC"]

    def seconds(name):
        val = updates[name]
        if isinstance(val, bool) or not isinstance(val, int) or not (10 <= val <= 86400):
            raise ValueError(f"{name} must be an integer between 10 and 86400")
        return val

    for key in INT_KEYS:
        # Together with a switched FIRMAE_ETC, the other branch's own value was only
        # carried over from the display: 360 must not replace the 60 of this branch.
        if key in updates and (seconds(key) != current[key] or etc_active == current["FIRMAE_ETC"]):
            wanted[key + BRANCH_SUFFIXES[etc_active]] = seconds(key)
        for suffix in BRANCH_SUFFIXES.values():
            if key + suffix in updates:
                wanted[key + suffix] = seconds(key + suffix)

    if "PSQL_IP" in updates:
        val = str(updates["PSQL_IP"]).strip()
        if not _HOST_RE.fullmatch(val):
            raise ValueError("Invalid PSQL_IP value")
        wanted["PSQL_IP"] = val

    # Only the assignments change: line ends and bytes that are not UTF-8 stay as they are
    with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
        old_lines = f.read().split("\n")
    lines = [old.removesuffix("\r") for old in old_lines]
    out_lines = []
    for line, (name, match) in zip(lines, _assignments(lines)):
        if name in wanted:
            indent, variable, _, tail = match.groups()
            value = str(wanted[name]).lower() if name in BOOL_KEYS else wanted[name]
            line = f"{indent}{variable}={value}{tail}"
        out_lines.append(line)

    _write_config(path, "\n".join(new + ("\r" if old.endswith("\r") else "")
                                  for new, old in zip(out_lines, old_lines)))

    return read_config(root)
