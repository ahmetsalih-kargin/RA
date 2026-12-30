"""Process runner and live log streaming manager for FirmAE GUI.

Runs FirmAE either:
  - locally on Linux / WSL2 (`./run.sh` or `sudo -n ./run.sh`),
  - via WSL2 from Windows (`wsl.exe -u root --exec ...`),
  - or via Docker (`python3 docker-helper.py ...`).

All invocations use argument lists (shell=False) and clean process-group teardown.
wsl.exe gets `--exec`, never `--`: it hands what follows `--` to the distribution's
shell, which would run a `$(...)` in a firmware name and fail on `(1)`.
"""

import codecs
import collections
import itertools
import os
import platform
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

from firmae.dbhost import is_db_host
from .security import (
    DOCKER_MODES,
    MAX_STAGE_TIMEOUT,
    VALID_MODES,
    VALID_RUNNERS,
    is_valid_brand,
    printable,
    resolve_within,
)

# What is kept of a job's output: whichever limit is reached first
MAX_LOG_LINES = 5000
MAX_LOG_CHARS = 8 << 20
MAX_LINE_CHARS = 8192       # a longer line is cut into pieces
MAX_JOBS_KEPT = 50
# Seconds between SIGTERM and SIGKILL when a job is stopped. A SIGKILL during the
# cleanup leaves QEMU, the mount, loop devices or TAP interfaces behind.
BUILD_STOP_GRACE = 10
# firmae/pipeline.py: the stage gets STAGE_GRACE (60 s) to end, then the release of the
# image RELEASE_TIMEOUT + RELEASE_GRACE (195 s), and each of them KILL_WAIT (30 s) more
# when it does not even end on SIGKILL (scripts/procgroup.py): 315 s
STOP_GRACE = 330
# docker-helper.py removes its container on SIGTERM: wind_down (firmae/__init__.py), then
# `docker stop`. When Docker is slow, their time limits add up to 191 s.
DOCKER_STOP_GRACE = 200
SIGNAL_TIMEOUT = 15         # for `wsl ... kill` and `sudo -n kill`
WSL_START_WAIT = 5          # for the process group's number of a job that just started
OUTPUT_LINGER = 5           # for the rest of the output once the job's process has ended
# Windows: a console of its own, not shown. Closing the panel's window would end wsl.exe
# at the same moment as us, and with it what the job still has to say.
OWN_CONSOLE = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Settings that run.sh, docker-helper.py and what they start read from the environment.
# wsl.exe and sudo do not pass the panel's environment on; these are handed over by name
# (WSLENV, --preserve-env), so that the password is not in a command line.
PASSED_SETTINGS = (
    "FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT",
    "FIRMAE_MAX_PARALLEL", "FIRMAE_SLOT_TIMEOUT", "FIRMAE_LOCK_PRUNE_DAYS",
    "FIRMAE_HWPROFILE", "FIRMAE_HWMOCK", "FIRMAE_HWMOCK_CONF",
    "FIRMAE_TIMEOUT_TAR2DB", "FIRMAE_TIMEOUT_IMAGE", "FIRMAE_TIMEOUT_NETWORK",
    "FIRMAE_TIMEOUT_HWPROFILE", "FIRMAE_TIMEOUT_ANALYSIS_STEP",
    "FIRMAE_QEMU_MEM_MAX", "FIRMAE_QEMU_CPU_QUOTA", "FIRMAE_QEMU_TASKS_MAX",
    "FIRMAE_EXTRACT_USER", "FIRMAE_EXTRACT_TMP", "FIRMAE_EXTRACT_TMP_MIB", "FIRMAE_EXTRACT_MEM_MIB",
    "FIRMAE_BROWSER_USER", "FIRMAE_BROWSER_TMP", "FIRMAE_BROWSER_LOCK_WAIT", "FIRMAE_CHROME_NO_SANDBOX",
    "FIRMAE_DOCKER_DB_HOST", "FIRMAE_DOCKER_APPARMOR", "FIRMAE_DOCKER_PRIVILEGED",
    "FIRMAE_DOCKER_MEMORY", "FIRMAE_DOCKER_CPUS", "FIRMAE_DOCKER_PIDS",
)

# In front of a job's program inside WSL: the first line of output is its process ID,
# which is also its process group. No firmware name is part of the script.
PRINT_PID = ["sh", "-c", 'echo "$$"; exec "$@"', "sh"]

# Mirror of firmae/errors.py ExitCode so GUI never breaks if firmae imports Linux-only modules
EXIT_CODE_INFO = {
    0: ("OK", "Başarılı", "Success"),
    1: ("INTERNAL", "Beklenmeyen iç hata", "Unexpected internal error"),
    2: ("USAGE", "Geçersiz parametre kullanımı", "Invalid usage / arguments"),
    3: ("PRIVILEGE", "Root yetkisi, firmae.config veya firmae-qemu hizmet hesabı eksik",
        "Root privilege, firmae.config or the firmae-qemu service account missing"),
    10: ("EXTRACTION", "Rootfs çıkarılamadı", "Rootfs extraction failed"),
    11: ("IMAGE_ID", "Veritabanı image ID döndürmedi", "Database returned no image ID"),
    12: ("DATABASE", "PostgreSQL veritabanına ulaşılamıyor", "PostgreSQL database unreachable"),
    20: ("ARCH", "Mimari tespit edilemedi / desteklenmiyor", "Architecture not found or unsupported"),
    30: ("IMAGE", "QEMU imajı oluşturulamadı", "QEMU image build failed"),
    40: ("NETWORK", "Ağ çıkarımı (network inference) başarısız", "Network inference failed"),
    50: ("UNREACHABLE", "Emülasyon çalıştı ancak web servisine ulaşılamadı", "Emulation ran, but web service unreachable"),
    60: ("ANALYSIS", "Zafiyet analizi aşaması başarısız", "Vulnerability analysis failed"),
    75: ("BUSY", "Aynı firmware/imaj başka bir FirmAE işlemi tarafından kilitli", "Firmware/image locked by another FirmAE run"),
    124: ("TIMEOUT", "Aşama zaman aşımına uğradı", "Stage timed out"),
    129: ("SIGHUP", "İşlem sonlandırıldı (SIGHUP)", "Terminated (SIGHUP)"),
    130: ("SIGINT", "Kullanıcı tarafından durduruldu (SIGINT)", "Interrupted (SIGINT)"),
    143: ("SIGTERM", "Durduruldu (SIGTERM)", "Stopped (SIGTERM)"),
}

MODE_FLAGS = {
    "check": "-c",
    "analyze": "-a",
    "run": "-r",
    "debug": "-d",
    "boot": "-b",
}

DOCKER_MODE_FLAGS = {
    "check": "-ec",
    "analyze": "-ea",
    "run": "-er",
    "debug": "-ed",
}

_STAGE_PATTERNS = [
    ("extract", re.compile(r"extract|extractor\.py|tar2db|\[-\]\s*extract", re.I)),
    ("arch", re.compile(r"getArch|architecture|arch\s*[:=]", re.I)),
    ("image", re.compile(r"makeImage|fixImage|image\.raw|Creating\s+image", re.I)),
    ("hwprofile", re.compile(r"\[hw\]|hwprofile|hw_profile\.json", re.I)),
    ("network", re.compile(r"makeNetwork|inferNetwork|Network\s+start|qemu\.initial", re.I)),
    ("check", re.compile(r"check_emulation|web\s*[:=]|ping\s*[:=]|hostfwd|\[!\]\s*Network\s+reachable", re.I)),
    ("analyze", re.compile(r"analyses_all|routersploit|fuzzer|nmap\.sh|analyze\s+mode", re.I)),
    ("debug", re.compile(r"debug\.py|socat|telnet|gdbserver|boot\s+debug", re.I)),
]

_IID_PATTERNS = [
    re.compile(r"^\[IID\]\s+([1-9][0-9]{0,17})$"),                 # firmae/pipeline.py
    # docker-helper.py: "docker0_fw.bin_1a2b3c4d (12) emulation finished."
    re.compile(r"\bdocker[0-9]+_[A-Za-z0-9_.-]+ \(([1-9][0-9]{0,17})\) (?:emulation|analysis) "),
    re.compile(r"\bIID\s*[:=]\s*([1-9][0-9]{0,17})\b"),
    re.compile(r"scratch/([1-9][0-9]{0,17})(?:/|\b)"),
    re.compile(r"images/([1-9][0-9]{0,17})\.tar\.gz"),
]


def is_wsl():
    if os.name != "posix":
        return False
    try:
        with open("/proc/version", "r", encoding="utf-8", errors="ignore") as f:
            ver = f.read().lower()
        return "microsoft" in ver or "wsl" in ver
    except OSError:
        return False


def windows_to_wsl_path(path):
    """Convert `C:\\foo\\bar` -> `/mnt/c/foo/bar` for wsl.exe invocations."""
    abs_p = os.path.abspath(path)
    try:
        abs_p.encode("utf-8")
    except UnicodeEncodeError:
        # NTFS allows half a surrogate pair; wsl.exe would pass U+FFFD, i.e. another name
        raise ValueError("The file or folder name contains invalid Unicode and cannot be passed to WSL; "
                         "rename it") from None
    drive, rest = os.path.splitdrive(abs_p)
    if drive and len(drive) >= 2 and drive[1] == ":":
        letter = drive[0].lower()
        unix_rest = rest.replace("\\", "/")
        if not unix_rest.startswith("/"):
            unix_rest = "/" + unix_rest
        return f"/mnt/{letter}{unix_rest}"
    return abs_p.replace("\\", "/")


def detect_environment(root):
    """Inspect host OS, root/sudo capability, WSL availability, and Python runtime."""
    sys_name = platform.system()
    on_windows = os.name == "nt"
    in_wsl = is_wsl()
    is_root = (os.geteuid() == 0) if hasattr(os, "geteuid") else False
    has_sudo = shutil.which("sudo") is not None
    has_wsl = shutil.which("wsl") is not None if on_windows else False
    wsl_distros = []
    if has_wsl:
        try:
            res = subprocess.run(
                ["wsl", "-l", "-q"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            if res.returncode == 0:
                # wsl -l outputs UTF-16LE on Windows
                raw = res.stdout.replace(b"\x00", b"").decode("utf-8", errors="ignore")
                wsl_distros = [line.strip() for line in raw.splitlines() if line.strip()]
        except (OSError, subprocess.TimeoutExpired):
            pass

    sudo_nopasswd = False
    if not on_windows and not is_root and has_sudo:
        try:
            res = subprocess.run(
                ["sudo", "-n", "true"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
            sudo_nopasswd = res.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            pass

    return {
        "os": sys_name,
        "is_windows": on_windows,
        "is_wsl": in_wsl,
        "is_root": is_root,
        "has_sudo": has_sudo,
        "sudo_nopasswd": sudo_nopasswd,
        "has_wsl": has_wsl,
        "wsl_distros": wsl_distros,
        "python": platform.python_version(),
        "root": root,
    }


def _parse_optional_timeout(val):
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        raise ValueError("Timeout cannot be boolean")
    s = str(val).strip()
    if not s.isdigit():
        raise ValueError(f"Invalid timeout value: {val}")
    n = int(s)
    if n < 0 or n > MAX_STAGE_TIMEOUT:
        raise ValueError(f"Timeout out of range (0..{MAX_STAGE_TIMEOUT})")
    return str(n)


def describe_exit_code(code):
    if code is None:
        return None
    entry = EXIT_CODE_INFO.get(int(code))
    if entry:
        return {"code": int(code), "name": entry[0], "tr": entry[1], "en": entry[2]}
    return {
        "code": int(code),
        "name": f"EXIT_{code}",
        "tr": f"Çıkış kodu {code}",
        "en": f"Exit code {code}",
    }


def launch_command(cmd, env_overrides):
    """(argv, environment, names) to start `cmd` with. `names` are the panel's own settings
    that wsl.exe or sudo would have dropped. sudo refuses them, and says so in the
    job's output, when sudoers does not allow this user to set variables."""
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    env.update(env_overrides)
    names = [n for n in PASSED_SETTINGS if env.get(n) and n not in env_overrides]
    if cmd[0] == "wsl":
        if re.match(r"[A-Za-z]:[\\/]", env.get("FIRMAE_HWMOCK_CONF", "")):
            env["FIRMAE_HWMOCK_CONF"] = windows_to_wsl_path(env["FIRMAE_HWMOCK_CONF"])
        others = [e for e in env.get("WSLENV", "").split(":") if e and e.split("/")[0] not in names]
        env["WSLENV"] = ":".join(others + [n + "/u" for n in names])      # u: from Windows to WSL
        env["WSL_UTF8"] = "1"                         # messages of wsl.exe itself, else UTF-16
        start = cmd.index("--exec") + 1
        return cmd[:start] + PRINT_PID + cmd[start:], env, names
    if cmd[0] == "sudo":
        if names:
            cmd = cmd[:2] + ["--preserve-env=" + ",".join(names)] + cmd[2:]
        return cmd, env, names
    return cmd, env, []


class Job:
    def __init__(self, job_id, kind, label, mode, runner, brand, firmware_rel, cmd, env_overrides):
        self.id = job_id
        self.ticket = secrets.token_urlsafe(16)     # opens the live log of this job, no more
        self.kind = kind            # "emulation" | "docker_build"
        self.label = printable(label)
        self.mode = mode
        self.runner = runner
        self.brand = brand
        self.firmware = printable(firmware_rel)
        self.cmd = list(cmd)
        self.env_overrides = dict(env_overrides)
        self.status = "running"     # running | succeeded | failed | stopped
        self.stage = "starting"
        self.stages_seen = ["starting"]
        self.iid = None
        self.exit_code = None
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.finished_at = None
        self.started_ts = time.monotonic()
        self.duration_s = 0.0
        self.process = None
        self.stopping = False       # a stop was requested and the job is cleaning up
        self.wsl_group = None       # its process group inside WSL ...
        self.first_line = threading.Event()     # ... which is in the first line (PRINT_PID)

        self._changed = threading.Condition()   # a new line, or the end; guards all of this
        self._lines = collections.deque()
        self._chars = 0
        self._line_seq = 0

    def append_line(self, text, stream="stdout"):
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        with self._changed:
            if self.status != "running":
                return              # written by a process that the job left behind
            self._line_seq += 1
            self._lines.append({
                "seq": self._line_seq,
                "ts": ts,
                "stream": stream,
                "text": text,
            })
            self._chars += len(text)
            while len(self._lines) > MAX_LOG_LINES or self._chars > MAX_LOG_CHARS:
                self._chars -= len(self._lines.popleft()["text"])
            self._changed.notify_all()
            if stream != "stdout":
                return

            # Detect stage transitions and IID
            for st_name, rx in _STAGE_PATTERNS:
                if rx.search(text):
                    self.stage = st_name
                    if st_name not in self.stages_seen:
                        self.stages_seen.append(st_name)
                    break

            if self.iid is None:
                for rx in _IID_PATTERNS:
                    m = rx.search(text)
                    if m:
                        try:
                            self.iid = int(m.group(1))
                        except ValueError:
                            pass
                        break

    def mark_finished(self, exit_code, stopped=False):
        with self._changed:
            self.exit_code = exit_code
            self.finished_at = datetime.now(timezone.utc).isoformat()
            self.duration_s = round(time.monotonic() - self.started_ts, 2)
            if stopped:
                self.status = "stopped"
            elif exit_code == 0:
                self.status = "succeeded"
                self.stage = "done"
            else:
                self.status = "failed"
            self._changed.notify_all()

    def wait_finished(self, timeout):
        with self._changed:
            return self._changed.wait_for(lambda: self.status != "running", timeout)

    def follow(self, after, timeout=0, limit=500):
        """(lines after number `after`, how many before them are not kept any more,
        summary). Waits up to `timeout` seconds for a new line or the job's end."""
        with self._changed:
            self._changed.wait_for(lambda: self._line_seq > after or self.status != "running", timeout)
            lines, missing = [], 0
            if self._line_seq > after:
                first = self._lines[0]["seq"]
                missing = max(0, first - after - 1)
                start = max(0, after + 1 - first)
                lines = list(itertools.islice(self._lines, start, start + limit))
            return lines, missing, self._summary_unlocked()

    def get_logs(self):
        with self._changed:
            return list(self._lines)

    def _summary_unlocked(self):
        dur = self.duration_s if self.finished_at else round(time.monotonic() - self.started_ts, 2)
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "mode": self.mode,
            "runner": self.runner,
            "brand": self.brand,
            "firmware": self.firmware,
            "ticket": self.ticket,
            "cmd_preview": printable(shlex.join(self.cmd)),
            "status": self.status,
            "stopping": self.stopping,
            "stage": self.stage,
            "stages_seen": list(self.stages_seen),
            "iid": self.iid,
            "exit_code": self.exit_code,
            "exit_info": describe_exit_code(self.exit_code),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": dur,
            "line_count": self._line_seq,
        }

    def summary(self):
        with self._changed:
            return self._summary_unlocked()


class JobManager:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self._lock = threading.Lock()
        self._jobs = collections.OrderedDict()
        self.closing = False        # the panel ends: no new jobs

    def list_jobs(self):
        with self._lock:
            return [j.summary() for j in reversed(self._jobs.values())]

    def get_job(self, job_id):
        with self._lock:
            return self._jobs.get(job_id)

    def active_count(self):
        with self._lock:
            return sum(1 for j in self._jobs.values() if j.status == "running")

    def build_emulation_command(self, payload):
        """Validate payload and build (cmd_list, env_overrides, metadata) safely."""
        if not isinstance(payload, dict):
            raise ValueError("Invalid request body")

        runner = str(payload.get("runner", "local")).strip().lower()
        if runner not in VALID_RUNNERS:
            raise ValueError(f"Unsupported runner: {runner}")

        mode = str(payload.get("mode", "check")).strip().lower()
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode: {mode}")
        if runner == "docker" and mode not in DOCKER_MODES:
            raise ValueError("Boot debug (-b) is only available in local/WSL mode")

        brand = str(payload.get("brand", "auto")).strip() or "auto"
        if not is_valid_brand(brand):
            raise ValueError("Invalid brand name (allowed: letters, digits, '.', '_', '-')")

        fw_rel = str(payload.get("firmware", "")).strip()
        fw_root = os.path.join(self.root, "firmwares")
        fw_abs = resolve_within(fw_root, fw_rel, allow_symlink=False)
        if not fw_abs or not os.path.isfile(fw_abs):
            raise ValueError("Selected firmware file does not exist inside firmwares/")

        # On Windows run.sh always runs inside WSL2, docker-helper.py if WSL is present
        # (works with Docker Desktop WSL integration)
        on_windows = os.name == "nt"
        use_wsl = on_windows and (runner == "local" or bool(
            shutil.which("wsl") and payload.get("use_wsl", True)))

        # Environment overrides (strictly allowlisted)
        env_overrides = {}
        hwprofile = payload.get("hwprofile")
        if hwprofile is False or str(hwprofile) == "0":
            env_overrides["FIRMAE_HWPROFILE"] = "0"
        elif hwprofile is True or str(hwprofile) == "1":
            env_overrides["FIRMAE_HWPROFILE"] = "1"

        hwmock = payload.get("hwmock")
        if hwmock is True or str(hwmock) == "1":
            env_overrides["FIRMAE_HWMOCK"] = "1"
            hwmock_conf = str(payload.get("hwmock_conf", "")).strip()
            if hwmock_conf:
                conf_abs = resolve_within(self.root, hwmock_conf, allow_symlink=False)
                if not conf_abs or not os.path.isfile(conf_abs):
                    raise ValueError("Selected FIRMAE_HWMOCK_CONF file is outside repo or missing")
                env_overrides["FIRMAE_HWMOCK_CONF"] = windows_to_wsl_path(conf_abs) if use_wsl else conf_abs

        for key in ("tar2db", "image", "network", "hwprofile"):
            t_key = f"timeout_{key}"
            if t_key in payload and payload[t_key] not in (None, ""):
                val = _parse_optional_timeout(payload[t_key])
                if val is not None:
                    env_overrides[f"FIRMAE_TIMEOUT_{key.upper()}"] = val

        if runner == "docker":
            if payload.get("docker_privileged"):
                raise ValueError("Privileged Docker mode is disabled")
            if payload.get("docker_apparmor_unconfined"):
                env_overrides["FIRMAE_DOCKER_APPARMOR"] = "unconfined"
            db_host = payload.get("docker_db_host")
            if db_host not in (None, ""):
                s_host = db_host.strip() if isinstance(db_host, str) else ""
                if not is_db_host(s_host):
                    raise ValueError("Invalid FIRMAE_DOCKER_DB_HOST")
                env_overrides["FIRMAE_DOCKER_DB_HOST"] = s_host

        db_port = payload.get("db_port")
        if db_port not in (None, ""):
            s_port = str(db_port).strip()
            if not s_port.isdigit() or not (1 <= int(s_port) <= 65535):
                raise ValueError("Invalid FIRMAE_DB_PORT")
            env_overrides["FIRMAE_DB_PORT"] = s_port

        distro = str(payload.get("wsl_distro", "")).strip()
        if use_wsl and distro and (distro.startswith("-") or not is_valid_brand(distro)):
            raise ValueError("Invalid WSL distribution name")

        # Build argument list without shell interpolation
        if runner == "docker":
            flag = DOCKER_MODE_FLAGS[mode]
            if use_wsl:
                wsl_root = windows_to_wsl_path(self.root)
                wsl_fw = windows_to_wsl_path(fw_abs)
                prefix = ["wsl"]
                if distro:
                    prefix += ["-d", distro]
                prefix += ["--cd", wsl_root, "--exec", "env"]
                for k, v in env_overrides.items():
                    prefix.append(f"{k}={v}")
                if flag in ("-ec", "-ea"):
                    cmd = prefix + ["python3", "docker-helper.py", flag, brand, wsl_fw]
                else:
                    cmd = prefix + ["python3", "docker-helper.py", flag, wsl_fw]
            else:
                py = sys.executable or "python3"
                if flag in ("-ec", "-ea"):
                    cmd = [py, "docker-helper.py", flag, brand, fw_abs]
                else:
                    cmd = [py, "docker-helper.py", flag, fw_abs]
        else:
            flag = MODE_FLAGS[mode]
            if on_windows:
                if not shutil.which("wsl"):
                    raise ValueError(
                        "Local mode on Windows requires WSL2 (wsl.exe not found). Use Docker mode or launch from WSL2."
                    )
                wsl_root = windows_to_wsl_path(self.root)
                wsl_fw = windows_to_wsl_path(fw_abs)
                cmd = ["wsl"]
                if distro:
                    cmd += ["-d", distro]
                cmd += ["-u", "root", "--cd", wsl_root, "--exec", "env"]
                for k, v in env_overrides.items():
                    cmd.append(f"{k}={v}")
                cmd += ["./run.sh", flag, brand, wsl_fw]
            else:
                is_root = hasattr(os, "geteuid") and os.geteuid() == 0
                if is_root:
                    cmd = ["./run.sh", flag, brand, fw_abs]
                else:
                    # Preserve allowed FIRMAE_* environment variables safely across sudo -n
                    sudo_cmd = ["sudo", "-n"]
                    for k, v in env_overrides.items():
                        sudo_cmd.append(f"{k}={v}")
                    cmd = sudo_cmd + ["./run.sh", flag, brand, fw_abs]

        label = f"{mode.upper()} ({runner}) — {brand} / {os.path.basename(fw_rel)}"
        return cmd, env_overrides, {
            "label": label,
            "mode": mode,
            "runner": runner,
            "brand": brand,
            "firmware": fw_rel,
        }

    def start_emulation(self, payload):
        cmd, env_overrides, meta = self.build_emulation_command(payload)
        return self._spawn_job(
            kind="emulation",
            label=meta["label"],
            mode=meta["mode"],
            runner=meta["runner"],
            brand=meta["brand"],
            firmware_rel=meta["firmware"],
            cmd=cmd,
            env_overrides=env_overrides,
        )

    def start_docker_build(self, payload=None):
        payload = payload or {}
        if not isinstance(payload, dict):
            raise ValueError("Invalid request body")
        if os.name == "nt" and shutil.which("wsl") and bool(payload.get("use_wsl", True)):
            wsl_root = windows_to_wsl_path(self.root)
            cmd = ["wsl", "--cd", wsl_root, "--exec", "bash", "./docker-init.sh"]
        else:
            cmd = ["bash", "./docker-init.sh"]
        return self._spawn_job(
            kind="docker_build",
            label="Docker Image Build (fcore:24.04)",
            mode="build",
            runner="docker",
            brand="-",
            firmware_rel="core/Dockerfile",
            cmd=cmd,
            env_overrides={},
        )

    def _spawn_job(self, kind, label, mode, runner, brand, firmware_rel, cmd, env_overrides):
        job_id = uuid.uuid4().hex[:12]
        job = Job(job_id, kind, label, mode, runner, brand, firmware_rel, cmd, env_overrides)
        argv, env, passed = launch_command(cmd, env_overrides)

        popen_kwargs = {
            "cwd": self.root,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "bufsize": 0,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = OWN_CONSOLE
        else:
            popen_kwargs["start_new_session"] = True

        # In one step: shutdown_all() must find every job that was started
        with self._lock:
            if self.closing:
                raise ValueError("The panel is shutting down")
            try:
                job.process = subprocess.Popen(argv, **popen_kwargs)
            except (OSError, ValueError) as e:        # ValueError: a NUL in an argument
                raise ValueError(printable(f"Failed to launch process: {e}")) from e
            job.append_line(f"[gui] Started: {printable(shlex.join(cmd))}", stream="system")
            if passed:
                job.append_line(f"[gui] Settings passed on from the panel's environment: {', '.join(passed)}",
                                stream="system")
            self._jobs[job_id] = job
            finished = [i for i, j in self._jobs.items() if j.status != "running"]
            for old in finished[:max(0, len(self._jobs) - MAX_JOBS_KEPT)]:
                del self._jobs[old]

        threading.Thread(target=self._watch, args=(job,), daemon=True).start()
        return job.summary()

    def _watch(self, job):
        """Thread of one job, until it has ended."""
        reader = threading.Thread(target=self._read_output, args=(job,), daemon=True)
        reader.start()
        rc = job.process.wait()
        reader.join(OUTPUT_LINGER)
        if reader.is_alive():
            # Not an error of the job, and it could last for ever. The reader goes on, so
            # that the process neither blocks nor dies on a closed pipe.
            job.append_line("[gui] A process that the job started is still running and holds the job's "
                            "output; the rest of it is not shown", stream="system")
        info = describe_exit_code(rc)
        job.append_line(
            f"[gui] Process exited with code {rc} ({info['name'] if info else rc})",
            stream="system",
        )
        job.mark_finished(rc, stopped=job.stopping)

    def _read_output(self, job):
        stdout = job.process.stdout
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        rest = ""
        try:
            while chunk := os.read(stdout.fileno(), 65536):
                *lines, rest = (rest + decoder.decode(chunk)).split("\n")
                for line in lines:
                    self._add_output(job, line)
                while len(rest) > MAX_LINE_CHARS:         # no newline in sight: do not collect it
                    self._add_output(job, rest[:MAX_LINE_CHARS])
                    rest = rest[MAX_LINE_CHARS:]
            rest += decoder.decode(b"", True)
            if rest:
                self._add_output(job, rest)
        except Exception as e:
            job.append_line(f"[gui] Output reader error: {e}", stream="stderr")
        finally:
            job.first_line.set()
            stdout.close()

    @staticmethod
    def _add_output(job, line):
        line = line.rstrip("\r")
        # "wsl: ...": a warning of wsl.exe, before the program starts
        if job.cmd[0] == "wsl" and not job.first_line.is_set() and not line.startswith("wsl: "):
            if re.fullmatch(r"[1-9][0-9]{0,9}", line):    # else a message of wsl.exe
                job.wsl_group = int(line)
                line = None
            job.first_line.set()
            if line is None:
                job.append_line(f"[gui] Process group inside WSL: {job.wsl_group}", stream="system")
                return
        for start in range(0, len(line) or 1, MAX_LINE_CHARS):
            job.append_line(line[start:start + MAX_LINE_CHARS], stream="stdout")

    @staticmethod
    def _signal_group(job, name):
        """Send SIGTERM or SIGKILL (`name`: TERM, KILL) to the job's process group.
        Returns what prevented it, "" when it was sent or the job has just ended."""
        proc = job.process
        group = proc.pid
        if job.cmd[0] == "wsl":
            job.first_line.wait(WSL_START_WAIT)
            group = job.wsl_group
            if group is None:
                return "its process group inside WSL is not known yet"
            argv = job.cmd[:job.cmd.index("--cd")] + ["--exec", "kill"]
        elif job.cmd[0] == "sudo":
            argv = ["sudo", "-n", "kill"]             # the job runs as root, we do not
        else:
            try:
                if os.name == "nt":
                    proc.terminate()                  # there is only this one
                else:
                    os.killpg(group, getattr(signal, "SIG" + name))
                return ""
            except ProcessLookupError:
                return ""
            except OSError as e:
                return str(e)
        argv += ["-" + name, "--", "-%d" % group]
        try:
            res = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=SIGNAL_TIMEOUT, check=False, env=dict(os.environ, WSL_UTF8="1"),
                                 creationflags=OWN_CONSOLE)
            if res.returncode == 0:
                return ""
            error = " ".join(res.stdout.decode("utf-8", errors="replace").split()) or "exit %d" % res.returncode
        except (OSError, subprocess.TimeoutExpired) as e:
            error = str(e)
        if proc.poll() is not None:
            return ""
        return printable(f"`{shlex.join(argv)}` failed: {error[:300]}")

    def stop_job(self, job_id):
        job = self.get_job(job_id)
        if not job:
            return False, "Job not found"
        with job._changed:
            if job.status != "running" or job.process is None:
                return False, "Job is not running"
            if job.stopping:                          # a second signal could cut off the cleanup
                return True, "The job is already stopping"
            job.stopping = True

        if job.kind != "emulation":
            grace = BUILD_STOP_GRACE
        else:
            grace = DOCKER_STOP_GRACE if job.runner == "docker" else STOP_GRACE
        proc = job.process
        error = self._signal_group(job, "TERM")
        if error and job.cmd[0] == "wsl":
            # The way it was: the group gets a SIGHUP then, but we lose its output
            job.append_line(f"[gui] {error}. Ending wsl.exe instead", stream="system")
            proc.terminate()
        elif error:
            job.stopping = False
            job.append_line(f"[gui] The job could not be stopped and is still running: {error}", stream="system")
            return False, f"The job could not be stopped and is still running: {error}"
        job.append_line(f"[gui] Stop requested: SIGTERM sent, the job has up to {grace} s to clean up",
                        stream="system")

        def _escalate():
            try:
                proc.wait(timeout=grace)
                return
            except subprocess.TimeoutExpired:
                pass
            job.append_line(f"[gui] The job did not end within {grace} s: sending SIGKILL. QEMU, mounts, loop "
                            "devices or TAP interfaces of the image can be left behind", stream="system")
            error = self._signal_group(job, "KILL")
            if error:
                job.append_line(f"[gui] The job is still running: {error}", stream="system")
                job.stopping = False                  # the user can try again

        threading.Thread(target=_escalate, daemon=True).start()
        return True, "Termination signal sent"

    def shutdown_all(self, wait=0):
        """Stop every job and refuse new ones. With `wait`, give them that many seconds to
        clean up, while we still read their output. Returns how many still run."""
        deadline = time.monotonic() + wait
        with self._lock:
            self.closing = True
            running = [j for j in self._jobs.values() if j.status == "running"]
        stops = [threading.Thread(target=self.stop_job, args=(j.id,), daemon=True) for j in running]
        for thread in stops:
            thread.start()
        for thread in stops:
            thread.join(max(wait, SIGNAL_TIMEOUT))
        for job in running:
            # in short steps: Windows delivers a Ctrl+C only between them
            while not job.wait_finished(0.2 if wait else 0) and time.monotonic() < deadline:
                pass
        return sum(1 for j in running if j.status == "running")
