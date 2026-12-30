#!/usr/bin/env python3

import sys
import threading
import subprocess as sp
import time
import os
import signal
import contextlib
import itertools
import json
import re
import secrets
import stat
import scripts.util as util
from firmae import FIND_PIPELINE, MANAGED_CONTAINER_LABEL, wind_down
from firmae.dbhost import is_db_host
from firmae.errors import ExitCode
from scripts.procgroup import raise_on_sigterm
import multiprocessing as mp
import logging, coloredlogs
coloredlogs.install(level=logging.DEBUG)
coloredlogs.install(level=logging.INFO)
#rootLogger = logging.getLogger()
#rootLogger.setLevel(logging.DEBUG)


class DockerSetupError(Exception):
    """The container cannot be started as configured; the message says why."""


def daemon_has_apparmor():
    """True when the Docker daemon confines containers with AppArmor, False when
    it does not, None when that cannot be determined."""
    try:
        out = sp.check_output(["docker", "info", "--format", "{{json .SecurityOptions}}"],
                              stderr=sp.DEVNULL, timeout=60)
        options = json.loads(out.decode())
    except (sp.CalledProcessError, sp.TimeoutExpired, OSError, ValueError) as e:
        logging.debug("[*] docker info: %s", e)
        return None
    if not isinstance(options, list):
        return None
    return any(isinstance(o, str) and "name=apparmor" in o for o in options)


def apparmor_flags(daemon_apparmor, setting):
    """Docker's default AppArmor profile denies the required mount."""
    if not daemon_apparmor:
        return []
    if setting == "unconfined":
        logging.warning("[!] Docker AppArmor confinement disabled (SECURITY.md S7)")
        return ["--security-opt", "apparmor=unconfined"]
    raise DockerSetupError(
        "Docker's default AppArmor profile blocks image mounting. "
        "FIRMAE_DOCKER_APPARMOR=unconfined weakens isolation; see SECURITY.md S7.")


LOOP_LABEL = "org.firmae.loop"
_LOOP_MINOR_RE = re.compile(r"0|[1-9][0-9]{0,6}")
# Prints the minor of an unbound loop device that is not reserved (argv: the
# minors in the labels of the other FirmAE containers). The kernel adds a device
# only when no unbound one exists, and a reserved one that is not attached yet
# counts as unbound: when all idle devices are reserved, add one here. At most
# one per call, numbered below LIMIT; it stays and is reused by later runs.
# The highest number wins: the host's `losetup --find` and snapd take the lowest.
LOOP_PROBE_SCRIPT = """
import errno, fcntl, os, sys
LOOP_CTL_ADD, LIMIT = 0x4C80, 4096
reserved = set(map(int, sys.argv[1:]))
ctl = os.open("/dev/loop-control", os.O_RDWR)    # also loads the loop module
present, idle, shifted = set(), [], False
for name in os.listdir("/sys/block"):
    if not name.startswith("loop") or not name[4:].isdigit():
        continue
    minor = int(name[4:])
    present.add(minor)
    try:
        with open("/sys/block/%s/dev" % name) as f:
            dev = f.read().strip()
    except OSError:
        continue
    if dev != "7:%d" % minor:
        shifted = True
    elif minor not in reserved and not os.path.exists("/sys/block/%s/loop" % name):
        idle.append(minor)
if idle:
    print(max(idle))
    sys.exit()
if shifted:
    sys.exit("loop.max_part is set: the minors are not the device numbers")
for minor in range(max([n for n in present if n < LIMIT], default=-1) + 1, LIMIT):
    if minor in reserved:
        continue
    try:
        fcntl.ioctl(ctl, LOOP_CTL_ADD, minor)
        print(minor)
        break
    except OSError as e:
        if e.errno != errno.EEXIST:              # somebody else just added it
            raise
"""
# Probe on the daemon's kernel, which can differ from the client's (Desktop).
# Only this ephemeral, networkless process gets loop-control. No host mounts.
LOOP_PROBE = [
    "docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only",
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--device", "/dev/loop-control:rw", "--entrypoint", "python3", "fcore",
    "-I", "-c", LOOP_PROBE_SCRIPT,
]


def available_loop():
    """Exclude devices held between mounts by another FirmAE container."""
    try:
        labels = sp.check_output(["docker", "ps", "-a", "--filter", "label=" + LOOP_LABEL,
                                  "--format", '{{.Label "org.firmae.loop"}}'], timeout=30,
                                 text=True).splitlines()
        used = [n for n in labels if _LOOP_MINOR_RE.fullmatch(n)]
        minor = sp.check_output(LOOP_PROBE + used, timeout=30, text=True).strip()
    except (OSError, sp.SubprocessError) as e:
        raise DockerSetupError("Cannot inspect free loop devices: %s" % e) from e
    if not _LOOP_MINOR_RE.fullmatch(minor) or minor in used:
        raise DockerSetupError("No unused Docker loop device available")
    return minor


HWMOCK_BUILD = "make -C sources/libhwmock install"
CONTAINER_ROOT = "/work/FirmAE"       # where the repo is mounted in the container


def hwmock_env_args(firmae_root, environ=None):
    """`docker run` -e arguments for libhwmock (opt-in), checked on the host.
    FIRMAE_HWMOCK: unset, "" or "0" -> nothing is passed; "1" -> passed by name
    (same rule as firmae/image.py), anything else is an error. With "1",
    binaries/libhwmock.so.<arch> must exist in the mounted repo, and
    FIRMAE_HWMOCK_CONF must be a file inside that repo (nothing else is
    mounted): the container gets its path under /work/FirmAE."""
    environ = os.environ if environ is None else environ
    value = environ.get("FIRMAE_HWMOCK")
    if value is None or value in ("", "0"):
        return []
    if value != "1":
        raise DockerSetupError("FIRMAE_HWMOCK must be 0 or 1, not %r" % value[:40])
    binaries = os.path.join(firmae_root, "binaries")
    try:
        built = any(n.startswith("libhwmock.so.") for n in os.listdir(binaries))
    except OSError:
        built = False
    if not built:
        raise DockerSetupError("FIRMAE_HWMOCK=1 needs binaries/libhwmock.so.<arch> in %s, "
                               "which does not exist: build it with `%s`"
                               % (firmae_root, HWMOCK_BUILD))
    args = ["-e", "FIRMAE_HWMOCK"]
    conf = environ.get("FIRMAE_HWMOCK_CONF")
    if conf:
        root = os.path.realpath(firmae_root)
        real = os.path.realpath(conf)
        try:
            rel = os.path.relpath(real, root)
        except ValueError:                      # another drive (Windows)
            rel = os.pardir
        if rel == os.curdir or rel == os.pardir or rel.startswith(os.pardir + os.sep):
            raise DockerSetupError("FIRMAE_HWMOCK_CONF=%s is outside the FirmAE directory %s; "
                                   "only that directory is mounted into the container, so put "
                                   "the file there" % (conf, root))
        if not os.path.isfile(real):
            raise DockerSetupError("FIRMAE_HWMOCK_CONF=%s is not a regular file" % conf)
        args += ["-e", "FIRMAE_HWMOCK_CONF=%s/%s" % (CONTAINER_ROOT, rel.replace(os.sep, "/"))]
    return args


MAX_PARALLEL_LIMIT = 1024
QEMU_HOST_ONLY = ("FIRMAE_QEMU_MEM_MAX", "FIRMAE_QEMU_CPU_QUOTA", "FIRMAE_QEMU_TASKS_MAX")
_MEMORY_RE = re.compile(r"[1-9][0-9]{0,9}[kmgKMG]?")
_CPUS_RE = re.compile(r"[0-9]{1,3}(\.[0-9]{1,2})?")
_PIDS_RE = re.compile(r"[1-9][0-9]{0,5}")
_MEMORY_UNITS = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}
DOCKER_MIN_MEMORY = 6 << 20      # `docker run --memory` refuses less than 6m


def max_parallel(environ=None):
    """FIRMAE_MAX_PARALLEL: None (no cap) when unset, "" or "0"; otherwise ASCII
    digits 1..1024, anything else is an error. Mirrors
    firmae/slots.py:max_parallel (this script stays standalone, so it is
    duplicated here; keep the two in step)."""
    environ = os.environ if environ is None else environ
    value = environ.get("FIRMAE_MAX_PARALLEL")
    if value is None or value in ("", "0"):
        return None
    if not re.fullmatch(r"[0-9]{1,4}", value) or not 1 <= int(value) <= MAX_PARALLEL_LIMIT:
        raise DockerSetupError("FIRMAE_MAX_PARALLEL must be a whole number from 1 to %d "
                               "(or unset/0 for no limit), not %r"
                               % (MAX_PARALLEL_LIMIT, value[:40]))
    return int(value)


def docker_limit_args(environ=None):
    """Optional `docker run` resource limits (all unset -> []):
    FIRMAE_DOCKER_MEMORY -> --memory (and --memory-swap with the same value, so
    swap cannot be used to get around it), FIRMAE_DOCKER_CPUS -> --cpus,
    FIRMAE_DOCKER_PIDS -> --pids-limit. Strictly validated; DockerSetupError."""
    environ = os.environ if environ is None else environ

    def get(name, regex, what):
        value = environ.get(name)
        if value is None or value == "":
            return None
        if not regex.fullmatch(value):
            raise DockerSetupError("%s must be %s, not %r" % (name, what, value[:40]))
        return value

    args = []
    memory = get("FIRMAE_DOCKER_MEMORY", _MEMORY_RE, "a size such as 2g, 512m or 6291456")
    if memory:
        unit = _MEMORY_UNITS.get(memory[-1].lower())      # no suffix: bytes
        size = int(memory[:-1]) * unit if unit else int(memory)
        if size < DOCKER_MIN_MEMORY:
            raise DockerSetupError("FIRMAE_DOCKER_MEMORY must be at least 6m "
                                   "(Docker's minimum), not %r" % memory)
        args += ["--memory", memory, "--memory-swap", memory]
    cpus = get("FIRMAE_DOCKER_CPUS", _CPUS_RE, "a number greater than 0 such as 2 or 1.5")
    if cpus:
        if float(cpus) <= 0:
            raise DockerSetupError("FIRMAE_DOCKER_CPUS must be greater than 0, not %r" % cpus)
        args += ["--cpus", cpus]
    pids = get("FIRMAE_DOCKER_PIDS", _PIDS_RE, "a whole number from 1 to 999999")
    if pids:
        args += ["--pids-limit", pids]
    return args


def check_db_host(environ=None):
    """FIRMAE_DOCKER_DB_HOST: the database's address as seen from the container
    (used by firmae.config there; unset or "" = its 172.17.0.1). The value is not
    repeated in the error: a pasted connection string would show its password."""
    environ = os.environ if environ is None else environ
    value = environ.get("FIRMAE_DOCKER_DB_HOST")
    if value and not is_db_host(value):
        raise DockerSetupError("FIRMAE_DOCKER_DB_HOST must be one IPv4 or IPv6 address or one "
                               "host name such as host.docker.internal (no port, no list, no URL)")


def refuse_host_only_limits(environ=None):
    """FIRMAE_QEMU_* (cgroup limits via systemd-run) only work in host mode; here
    they would be silently ignored, so refuse instead."""
    environ = os.environ if environ is None else environ
    set_ = [n for n in QEMU_HOST_ONLY if environ.get(n)]
    if set_:
        raise DockerSetupError("%s set: FIRMAE_QEMU_* limits are host-mode only and do not "
                               "apply to containers; use FIRMAE_DOCKER_MEMORY/CPUS/PIDS "
                               "instead" % ", ".join(set_))


# FIRMAE_TIMEOUT_<name> of the pipeline's stages before the emulation result, and of
# analyses/analyses_all.sh, which applies one limit to each of its five steps:
# ANALYSIS_STEP_LIMIT (its STEP_LIMIT; keep the two in step) when it is not set
EMULATION_LIMITS = ("TAR2DB", "IMAGE", "NETWORK", "HWPROFILE")
ANALYSIS_LIMITS = ("ANALYSIS_STEP",) * 5
ANALYSIS_STEP_LIMIT = 14400
MAX_STAGE_TIMEOUT = 7 * 24 * 3600


def wait_limit(default, names, environ=None, unset=0):
    """How long we wait for a result: `default` seconds plus the limits the user set
    with FIRMAE_TIMEOUT_* (else we would give up before the stage does), None
    (no limit) when one of them is 0. Read like stage_timeout() in
    firmae/pipeline.py: anything but a whole number is "not set", for which
    `unset` seconds are added."""
    environ = os.environ if environ is None else environ
    total = default
    for name in names:
        value = environ.get("FIRMAE_TIMEOUT_" + name, "").strip()
        digits = value.lstrip("0")
        if not (value.isascii() and value.isdigit()) or len(digits) > 12:
            total += unset
            continue
        if not digits:
            return None
        total += min(int(digits), MAX_STAGE_TIMEOUT)
    return total


def container_name(idx, firmware):
    """A name docker accepts ([a-zA-Z0-9][a-zA-Z0-9_.-]*) that still shows the
    firmware's. The random end keeps runs of equally named files apart, also
    those of other docker-helper.py processes."""
    readable = re.sub(r"[^A-Za-z0-9.-]+", "_", firmware)[:60]
    return "docker%d_%s_%s" % (idx, readable, secrets.token_hex(4))


# what RUN_DETACHED writes for such a container
RUN_FILE = re.compile(r"(docker[0-9]+_[A-Za-z0-9_.-]{0,60}_[0-9a-f]{8})\.(?:log|status)")


def is_utf8(name):
    try:
        os.fsencode(name).decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def bind_mount(source, target, mode):
    """`docker run` arguments that mount the directory `source`. -v ends the path at
    its first ":"; a path that has one needs --mount, whose value is a CSV line."""
    if not is_utf8(source):
        raise DockerSetupError("the docker client cannot pass on a directory name that is not "
                               "valid UTF-8; rename it: %r" % source)
    if ":" not in source:
        return ["-v", "%s:%s:%s" % (source, target, mode)]
    fields = ["type=bind", "source=" + source, "target=" + target]
    if mode == "ro":
        fields.append("readonly")
    return ["--mount", ",".join('"%s"' % f.replace('"', '""') for f in fields)]


# scratch/ is shared with the container. If its root is hostile, a file there can be
# a link to one of ours, a FIFO that blocks us or a device: nothing below follows a
# link inside scratch/ or opens anything but a regular file.

def open_dir(path, *parts):
    """fd of the directory path/parts...; a link in `parts` is an error (OSError)."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    for part in parts:
        try:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        finally:
            os.close(fd)
        fd = child
    return fd


def read_regular(path, *parts, limit, tail=False, since=None):
    """The first (with `tail` the last) `limit` bytes of the regular file path/parts...;
    None for anything else, on an error, and when it is older than `since`."""
    try:
        directory = open_dir(path, *parts[:-1])
        try:
            # O_PATH does not open the file itself: a device or FIFO is not touched
            found = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        finally:
            os.close(directory)
        try:
            info = os.fstat(found)
            if not stat.S_ISREG(info.st_mode) or (since is not None and info.st_mtime < since):
                return None
            with open("/proc/self/fd/%d" % found, "rb") as f:
                if tail and info.st_size > limit:
                    f.seek(info.st_size - limit)
                return f.read(limit)
        finally:
            os.close(found)
    except OSError:
        return None


def write_new(directory, name, data):
    """Write `data` to a new file `name`; what had that name (a link?) is removed first."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(name, dir_fd=directory)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o644, dir_fd=directory)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


@contextlib.contextmanager
def defer_sigterm(*also):
    """SIGTERM/SIGHUP (and `also`) stay pending until the block has ended: they must
    not cut off the creation of a container or its cleanup. The docker commands in such
    a block need start_new_session=True: the GUI's Stop signals our whole
    process group, and the docker client accepts SIGTERM again by itself."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    try:
        # a handler can still run in this call, and its exception come out of it
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP, *also})
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


class docker_helper:
    def __init__(self, firmae_root, remove_image=False):
        self.firmae_root = firmae_root
        self.scratch = os.path.join(firmae_root, "scratch")
        self.started = set()           # names of the containers this process created
        self.count = 0
        self.last_core = None
        self.__sync_status()
        self.remove_image = remove_image
        self.daemon_apparmor = daemon_has_apparmor()

    def __sync_status(self):
        containers = self.get_container_list(with_pause=True)
        self.count = len(containers)
        logging.debug("[*] current core : {}".format(self.count))

    # All docker invocations use argument lists (no shell). Firmware file names
    # and brands are passed to the in-container bash as positional parameters,
    # never pasted into a command string (SECURITY.md S6).
    RUN_IN_CONTAINER = 'cd /work/FirmAE && ./run.sh "$1" "$2" "/work/firmwares/$3"'

    # The docker client replaces bytes that are not UTF-8: such a file name travels
    # in octal, and this puts it back into $3 first.
    DECODE_NAME = 'printf -v name %b "$3" && set -- "$1" "$2" "$name" "${@:4}" && '

    # In the background, with $4 = the container's name: output in scratch/$4.log and
    # run.sh's exit status in scratch/$4.status, where we find it also when the
    # container is gone. The trap keeps this shell alive until run.sh has ended when
    # their process group gets a signal (STOP_PIPELINE in firmae/__init__.py).
    RUN_DETACHED = ('trap : HUP INT TERM; { %s; } > "/work/FirmAE/scratch/$4.log" 2>&1; '
                    'echo $? > "/work/FirmAE/scratch/$4.status"')

    # settings handed to the container when set on the host: the database
    # password, the database port (FIRMAE_DB_PORT; unset = PostgreSQL's 5432),
    # its address for the container (check_db_host), the disk and memory quota of the
    # extraction, the hardware profile switch, the pruning of firmware locks
    # (scratch/.locks is shared) and the stage limits. The host side (get_iid below)
    # reads password and port through scripts/util.py, and always connects to 127.0.0.1.
    # Not here: FIRMAE_HWMOCK* (hwmock_env_args), the limits this script applies or
    # refuses itself, and names of accounts and directories of the host
    # (FIRMAE_EXTRACT_USER, FIRMAE_EXTRACT_TMP, FIRMAE_BROWSER_*).
    PASSED_ENV = ("FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT", "FIRMAE_DOCKER_DB_HOST",
                  "FIRMAE_EXTRACT_TMP_MIB", "FIRMAE_EXTRACT_MEM_MIB",
                  "FIRMAE_HWPROFILE", "FIRMAE_LOCK_PRUNE_DAYS",
                  "FIRMAE_TIMEOUT_TAR2DB", "FIRMAE_TIMEOUT_IMAGE", "FIRMAE_TIMEOUT_NETWORK",
                  "FIRMAE_TIMEOUT_HWPROFILE", "FIRMAE_TIMEOUT_ANALYSIS_STEP")

    def get_container_list(self, with_pause=False):
        """Names of the running FirmAE containers, oldest first. Never others:
        `-c` and `-s` run the user's command in every one of them."""
        argv = ["docker", "ps", "--filter", "label=" + MANAGED_CONTAINER_LABEL]
        if not with_pause:
            argv += ["--filter", "status=running"]
        return sp.check_output(argv + ["--format", "{{.Names}}"]).decode().split()[::-1]

    STOP_GRACE_SECONDS = 20
    # `docker stop` kills the container after 10 s. Signals do not end our cleanup
    # (raise_on_sigterm), so it must not wait for ever for a Docker that hangs
    STOP_TIMEOUT = 60

    # stops the pipeline and releases its loop device first: wind_down in firmae/__init__.py
    def stop_core(self, container_name):
        def in_container(argv, timeout):
            try:
                return sp.run(["docker", "exec", container_name] + argv, start_new_session=True,
                              stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout).returncode
            except (OSError, sp.SubprocessError) as e:
                logging.debug("[*] %s: %s: %s", container_name, argv[0], e)
                return None
        wind_down(in_container, self.STOP_GRACE_SECONDS)
        return sp.check_output(["docker", "stop", container_name], start_new_session=True,
                               timeout=self.STOP_TIMEOUT)

    def run_core(self, idx, mode, brand, firmware_path, docker_name):
        return self._run_core(idx, mode, brand, firmware_path, docker_name)[0]

    # The host setup still needs mount and TAP privileges. Never share
    # the host /dev tree or grant access to a whole block-device major.
    # SYS_PTRACE: the web check of a DHCP image accepts an answer only if `ss -p`
    # shows that this image's QEMU owns the port. QEMU runs as firmae-qemu and is
    # non-dumpable, so without it root cannot read /proc/<pid>/fd and every such
    # image is reported as web=false. It reaches only the processes of the
    # container's own PID namespace, whose root already has SYS_ADMIN; QEMU itself
    # loses all capabilities with -runas. Never combine it with --pid=host.
    NARROW_FLAGS = (
        "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--cap-add", "SYS_PTRACE",
        "--cap-drop", "NET_BIND_SERVICE", "--cap-drop", "AUDIT_WRITE",
        "--security-opt", "no-new-privileges", "--device", "/dev/net/tun",
    )

    def run_argv(self, env_args, firmware_root, docker_name):
        if os.environ.get("FIRMAE_DOCKER_PRIVILEGED") == "1":
            raise DockerSetupError("FIRMAE_DOCKER_PRIVILEGED=1 is no longer supported")
        security = apparmor_flags(self.daemon_apparmor, os.environ.get("FIRMAE_DOCKER_APPARMOR"))
        limits = docker_limit_args(os.environ)
        mounts = (bind_mount(self.firmae_root, CONTAINER_ROOT, "ro")
                  + bind_mount(firmware_root, "/work/firmwares", "ro"))
        for name in ("scratch", "images"):
            path = os.path.join(self.firmae_root, name)
            if os.path.islink(path):
                raise DockerSetupError("Refusing symlinked output directory: %s" % path)
            os.makedirs(path, exist_ok=True)
            mounts += bind_mount(path, CONTAINER_ROOT + "/" + name, "rw")
        minor = available_loop()
        device = ["--label", LOOP_LABEL + "=" + minor, "--env", "FIRMAE_LOOP_MINOR=" + minor,
                  "--device-cgroup-rule", "b 7:" + minor + " rmw"]
        return (["docker", "run", "-dit", "--rm"] + env_args
                + ["--label", MANAGED_CONTAINER_LABEL] + mounts + list(self.NARROW_FLAGS)
                + device + security + limits + ["--name", docker_name, "fcore"])

    def start_container(self, env_args, firmware_root, docker_name):
        # Serialize the device selection and label publication across workers.
        import fcntl
        lock = os.open(self.firmae_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            argv = self.run_argv(env_args, firmware_root, docker_name)
            # a container that is only half started would stay. Ctrl-C does not reach
            # the client in its own session, but check_output would kill it
            with defer_sigterm(signal.SIGINT):
                sp.check_output(argv, start_new_session=True)
                self.started.add(docker_name)
        finally:
            os.close(lock)

    # How long to wait for the extractor to register the image in the database
    IID_WAIT_SECONDS = 300

    # Exit codes of a run that did not work on the image: what scratch/<IID>/ holds
    # is an earlier run's, or belongs to one that is still running (BUSY).
    NOT_RUN = (ExitCode.USAGE, ExitCode.PRIVILEGE, ExitCode.DATABASE, ExitCode.BUSY)

    def _run_core(self, idx, mode, brand, firmware_path, docker_name):
        """Returns (docker_name, exit code): the code run.sh ended with in the
        container (firmae/errors.py), also when the firmware does not emulate;
        INTERNAL when that cannot be determined, TIMEOUT when we gave up waiting.
        Anything but 0 is logged with its reason."""
        firmware_root = os.path.dirname(firmware_path)
        firmware = os.path.basename(firmware_path)
        script, name_arg = self.RUN_IN_CONTAINER, firmware
        if not is_utf8(firmware):
            script = self.DECODE_NAME + script
            name_arg = "".join("\\0%03o" % b for b in os.fsencode(firmware))
        check_db_host()                                   # DockerSetupError: no container yet
        # passed by name only (`-e NAME`): the value never shows up in `ps`
        env_args = []
        for name in self.PASSED_ENV:
            if name in os.environ:
                env_args += ["-e", name]
        env_args += hwmock_env_args(self.firmae_root)     # DockerSetupError: no container yet
        self.start_container(env_args, firmware_root, docker_name)
        logging.info("[*] {} emulation start!".format(docker_name))
        time.sleep(5)

        t0 = time.time()
        # `docker exec -t` refuses to start when stdin is not a terminal
        tty = sys.stdin is not None and sys.stdin.isatty()
        if mode == "-d" or (mode == "-r" and not tty):
            # in the foreground, on the caller's terminal if there is one. Run mode
            # without a terminal (GUI) has no use for the shell below: it would end
            # at once, and the container with it.
            rc = sp.call(["docker", "exec", "-it" if tty else "-i", docker_name, "bash", "-c",
                          script, "_", mode, brand, name_arg])
            if mode == "-d" and rc == 130:      # ExitCode.SIGINT: Ctrl-C ends the console
                return docker_name, 0
            return docker_name, self.report(docker_name, None, rc)

        # in the background; the log has a name of its own, because another run of an
        # equally named file can be active and an earlier one's must not be read
        log = (docker_name + ".log",)
        logging.info("[*] %s log: scratch/%s", docker_name, log[0])
        sp.check_output(["docker", "exec", "-d", docker_name, "bash", "-c",
                         self.RUN_DETACHED % script, "_", mode, brand, name_arg, docker_name])

        if mode == "-r":
            # the status of the user's last command is not a failure of ours
            rc = sp.call(["docker", "exec", "-it", docker_name, "bash", "-c", "bash; exit 0"])
            status = self.read_status(docker_name)
            if status is not None:                 # it ended before the shell did
                return docker_name, self.report(docker_name, log, status)
            if rc != 0:
                logging.error("[-] %s: the shell ended with status %s", docker_name, rc)
            return docker_name, int(ExitCode.INTERNAL) if rc else 0

        time.sleep(10)
        # the extractor registers the image in the database; wait for it
        failure = None

        def registered():
            nonlocal failure
            try:
                iid = util.get_iid(firmware_path, "127.0.0.1")
                failure = None
                return iid or None
            except Exception as e:
                failure = " ".join(str(e).split()) or type(e).__name__
                logging.debug("[*] %s get_iid: %s", docker_name, failure)
        iid = self.wait_for(docker_name, self.IID_WAIT_SECONDS, registered)
        if iid is None:
            if failure:
                logging.error("[-] %s: cannot ask the database on 127.0.0.1 for the image id: %s",
                              docker_name, util.printable(failure))
            ended = self.pipeline_status(docker_name, "the image id in the database")
            if failure and ended[0] == ExitCode.TIMEOUT and ended[1]:
                ended = None, ended[1]             # it may work, only we cannot follow it
            return docker_name, self.report(docker_name, log, *ended)

        # check success of extractor
        tarball = "images/%s.tar.gz" % iid
        tgz_path = os.path.join(self.firmae_root, tarball)
        if not self.wait_for(docker_name, 300, lambda: os.path.exists(tgz_path) or None):
            return docker_name, self.report(docker_name, log, *self.pipeline_status(docker_name, tarball))

        # check
        emulation_result = self.check_result(firmware, docker_name, brand, iid, True, since=t0)
        time_elapsed = time.time() - t0
        if emulation_result is None:
            ended = self.pipeline_status(docker_name, "scratch/%s/result" % iid)
        elif not emulation_result or mode != "-a":
            ended = self.pipeline_status(docker_name)
        else:                                      # the analysis follows, or it was another run's result
            ended = self.read_status(docker_name), None
        if ended[0] in self.NOT_RUN:
            return docker_name, self.report(docker_name, log, *ended)

        log = self.file_run(iid, docker_name, firmware_path, time_elapsed)

        if emulation_result:
            logging.info("[+] %s (%d) emulation finished. (%0.4fs)", docker_name, iid, time_elapsed)

            # analyses
            if mode == "-a":
                t1 = time.time()
                analyses_result = self.check_result(firmware, docker_name, brand, iid, False, since=t0)
                time_elapsed = time.time() - t1
                ended = self.pipeline_status(docker_name, None if analyses_result is not None else
                                             "scratch/%s/analysis_log/result" % iid)

                if analyses_result == "partial":
                    logging.warning("[!] %s (%d) analysis incomplete, failed steps: %s. (%0.4fs)",
                                    docker_name, iid, self.failed_steps(iid), time_elapsed)
                elif analyses_result:
                    logging.info("[+] %s (%d) analysis finished. (%0.4fs)", docker_name, iid, time_elapsed)
                else:
                    logging.error("[-] %s (%d) analysis failed. (%0.4fs)", docker_name, iid, time_elapsed)

        else:
            logging.error("[-] %s (%d) emulation failed. (%0.4fs)", docker_name, iid, time_elapsed)

        return docker_name, self.report(docker_name, log, *ended)

    def file_run(self, iid, docker_name, firmware_path, time_elapsed):
        """Put time_elapsed, fullname and the log into scratch/<IID>/. Returns where the
        log is now, below scratch/. The container can write there as well: a
        surprise is reported, but does not cost the run its result or analysis."""
        log = (docker_name + ".log",)
        name = os.path.basename(firmware_path) + ".log"
        if len(os.fsencode(name)) > 255:           # NAME_MAX
            name = log[0]
        try:
            work = open_dir(self.scratch, str(iid))
        except FileNotFoundError:
            return log
        except OSError as e:
            logging.warning("[!] %s: scratch/%s: %s", docker_name, iid, e)
            return log
        try:
            write_new(work, "time_elapsed", b"%0.4f\n" % time_elapsed)
            write_new(work, "fullname", os.fsencode(firmware_path) + b"\n")
            os.rename(os.path.join(self.scratch, log[0]), name, dst_dir_fd=work)     # replaces a link
            log = (str(iid), name)
            if self.remove_image:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink("image.raw", dir_fd=work)
        except OSError as e:
            logging.warning("[!] %s: scratch/%s: %s", docker_name, iid, e)
        finally:
            os.close(work)
        return log

    # ------------------------------------------------------- end of the pipeline

    PIPELINE_CHECK_SECONDS = 15
    # After its result the pipeline still stops QEMU and releases the image (up to
    # RELEASE_TIMEOUT, 180 s)
    STATUS_WAIT_SECONDS = 300

    def wait_for(self, docker_name, seconds, ready):
        """Ask ready() once a second until it answers something else than None, and
        return that. None when the pipeline has ended or, with a limit, the
        `seconds` are over: then there is nothing left to wait for."""
        for i in (itertools.count() if seconds is None else range(seconds)):
            answer = ready()
            if answer is not None:
                return answer
            if self.read_status(docker_name) is not None:
                return ready()                     # it may have finished just now
            if i % self.PIPELINE_CHECK_SECONDS == self.PIPELINE_CHECK_SECONDS - 1 \
                    and not self.pipeline_running(docker_name):
                time.sleep(1)                      # RUN_DETACHED writes the status after that
                return ready()
            time.sleep(1)
        return None

    def read_status(self, docker_name):
        """run.sh's exit status (RUN_DETACHED), None while it has not ended."""
        text = read_regular(self.scratch, docker_name + ".status", limit=16) or b""
        status = re.fullmatch(rb"([0-9]{1,3})\n", text)
        return int(status.group(1)) if status else None

    def pipeline_status(self, docker_name, missing=None):
        """(status, reason) for report(), once the pipeline has ended. `missing`: what we
        waited for in vain; if the pipeline still runs then, we give up (TIMEOUT)."""
        status = self.read_status(docker_name)
        if status is None and not self.pipeline_running(docker_name):
            time.sleep(1)
            return self.read_status(docker_name), None
        if status is None and missing:
            return int(ExitCode.TIMEOUT), "gave up waiting for %s" % missing
        if status is None:
            status = self.wait_for(docker_name, self.STATUS_WAIT_SECONDS, lambda: self.read_status(docker_name))
        return status, None

    def report(self, docker_name, log, status, reason=None):
        """Our exit code for a pipeline that ended with `status` (None: unknown). Logs
        one line unless that is 0. `log`: its log below scratch/, None: the
        output went to the caller's terminal."""
        if status == 0:
            return 0
        code = ExitCode.INTERNAL
        if status in list(ExitCode):
            code = ExitCode(status)
            reason = reason or self.last_error(log, code)
        elif status is None:
            reason = reason or ("the pipeline left no exit status: its container was removed, or it did "
                                "not end within %d s after its result" % self.STATUS_WAIT_SECONDS)
        elif status > 128:
            reason = "run.sh was killed by signal %d" % (status - 128)
        else:
            reason = "run.sh or docker exec exited with status %d" % status
        where = "log: scratch/" + "/".join(log) if log else "see above"
        logging.error("[-] %s: exit %d (%s): %s (%s)", docker_name, code, code.name,
                      reason or "no reason given", util.printable(where))
        return int(code)

    # Characters shown of one log line. The database message has at most about 1500:
    # util.py's reason (1000), the address (253) and the fixed text
    LOG_LINE_MAX = 2000
    LOG_TAIL_BYTES = 64 * 1024
    ERROR_LINE = re.compile(r"\[(?:\x1b\[31m)?-(?:\x1b\[0m)?\] (.*)")

    def last_error(self, log, code):
        """The last "[-] ..." line of the log: firmae/pipeline.py says there why it
        failed. The last line of all if there is none or after a traceback. The
        container writes that file, so its text is bounded and made printable."""
        tail = read_regular(self.scratch, *log, limit=self.LOG_TAIL_BYTES, tail=True) if log else None
        lines = [line for line in (tail or b"").decode(errors="replace").splitlines() if line.strip()]
        errors = [m.group(1) for m in map(self.ERROR_LINE.match, lines) if m]
        if code == ExitCode.INTERNAL and any(line.startswith("Traceback ") for line in lines):
            errors = []
        reason = (errors or lines or [""])[-1]
        return util.printable(reason.strip()[:self.LOG_LINE_MAX])

    def run_command(self, core, cmd):
        """Run the user's own command string in a container (`-c` mode)."""
        result = '[-] failed'
        try:
            result = sp.check_output(["docker", "exec", core, "bash", "-c", cmd]).decode()
        except (sp.CalledProcessError, OSError) as e:
            logging.error("[-] %s: %s", core, e)

        return result

    def run_script(self, core, script):
        """Copy the user's script into a container's / and run it (`-s` mode)."""
        result = '[-] failed'
        try:
            sp.check_output(["docker", "cp", script, "{}:/".format(core)])
            result = sp.check_output(["docker", "exec", core,
                                      "/" + os.path.basename(script)]).decode()
        except (sp.CalledProcessError, OSError) as e:
            logging.error("[-] %s: %s", core, e)

        return result

    def failed_steps(self, iid):
        """The steps of analyses_all.sh that failed, as "rsf (127), nmap (1)"."""
        data = read_regular(self.scratch, str(iid), "analysis_log", "steps", limit=4096)
        if data is None:
            return "unknown"
        steps = [line.split() for line in data.decode(errors="replace").splitlines()]
        return util.printable(", ".join("%s (%s)" % tuple(s) for s in steps if len(s) == 2 and s[1] != "0"))

    def check_result(self, firmware, docker_name, brand, iid, is_emulation=True, since=None):
        """Wait for the result file: True or False, or "partial" for an analysis
        of which only some steps succeeded; None when there is none, because the
        pipeline (e.g. makeImage.sh) failed or the time is up. With `since` (epoch
        seconds), a result file older than that belongs to a previous run and is ignored."""
        time.sleep(10) # wait until re-run
        if is_emulation:
            result_path = (str(iid), "result")
            timeout = wait_limit(2400, EMULATION_LIMITS)
        else:
            result_path = (str(iid), "analysis_log", "result")
            timeout = wait_limit(3600, ANALYSIS_LIMITS, unset=ANALYSIS_STEP_LIMIT)

        def verdict():
            data = read_regular(self.scratch, *result_path, limit=4096, since=since)
            result = (data or b"").decode(errors="replace").strip()
            if not result:                         # an empty file is about to be written
                return None
            if result == "partial" and not is_emulation:
                return result
            return result == "true"
        return self.wait_for(docker_name, timeout, verdict)

    def pipeline_running(self, docker_name):
        """True while run.sh (`python3 -m firmae`) still runs in the container.
        When that cannot be determined (docker error), assume it still runs."""
        try:
            res = sp.run(["docker", "exec", docker_name] + list(FIND_PIPELINE),
                         stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=60)
        except (OSError, sp.SubprocessError):
            return True
        return res.returncode != 1      # pgrep: 1 = no such process

    def prune_logs(self):
        """FIRMAE_LOCK_PRUNE_DAYS=N (opt-in, see firmae/lockprune.py): also remove the
        files that runs without an image id and -er runs left in scratch/, when
        nothing was written to them for N days. With 0 (every free lock) they all
        stay: else the log of a failed run would be gone at the next start."""
        from firmae import lockprune
        try:
            days = lockprune.prune_days()
        except ValueError:                         # run.sh refuses it and says why
            return
        if not days:
            return
        try:
            running = self.get_container_list(with_pause=True)
            scratch = open_dir(self.firmae_root, "scratch")
        except (sp.SubprocessError, OSError) as e:
            logging.debug("[*] old logs not removed: %s", e)
            return
        try:
            oldest = time.time() - days * lockprune.DAY
            for name in os.listdir(scratch):
                run = RUN_FILE.fullmatch(name)
                if not run or run.group(1) in running:
                    continue
                with contextlib.suppress(OSError):
                    info = os.stat(name, dir_fd=scratch, follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_mtime < oldest:
                        os.unlink(name, dir_fd=scratch)
                        logging.debug("[*] removed scratch/%s", name)
        finally:
            os.close(scratch)

# option -> its arguments
ARGUMENTS = {
    "-ec": ("brand", "firmware|directory|file.list"),       # check
    "-ea": ("brand", "firmware|directory|file.list"),       # analyze
    "-er": ("firmware",), "-ed": ("firmware",),             # run, debug
    "-c": ("command",), "-s": ("script",),
}

def print_usage(argv0):
    print("[*] Usage")
    for option, names in ARGUMENTS.items():
        print("sudo %s %s %s" % (argv0, option, " ".join("<%s>" % n for n in names)))
    print("-ec: check, -ea: analyze, -er: run, -ed: debug; a .list file has lines \"brand,path\"\n"
          "-c, -s: run a command or a script in every running FirmAE container")
    return

def docker_error(e):
    """An exception of subprocess in one line, without the long docker command line."""
    if isinstance(e, sp.CalledProcessError):
        return "`%s` exited with status %s (its message is above)" % (" ".join(e.cmd[:2]), e.returncode)
    if isinstance(e, sp.TimeoutExpired):
        return "`%s` did not end within %d s" % (" ".join(e.cmd[:2]), e.timeout)
    return str(e)

def runner(args):
    """Run one firmware. Returns its exit code (_run_core; INTERNAL when we could not
    run it); it does not raise for ordinary errors so a pool worker can report it."""
    (idx, dh, mode, brand, firmware_path) = args
    if not os.path.isfile(firmware_path):
        logging.error("[-] Can't find firmware file: %s", firmware_path)
        return int(ExitCode.USAGE)

    docker_name = container_name(idx, os.path.basename(firmware_path))
    code = int(ExitCode.INTERNAL)
    old = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    try:
        try:
            code = dh._run_core(idx, mode, brand, firmware_path, docker_name)[1]
        except DockerSetupError as e:
            logging.error("[-] %s: not started: %s", docker_name, e)
        except (sp.SubprocessError, OSError) as e:
            logging.error("[-] %s: %s", docker_name, docker_error(e))
        except Exception:
            import traceback
            traceback.print_exc()
        # already here: the exception of a signal that comes at the start of the
        # `finally` block would leave it before the container is stopped
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP, signal.SIGINT})
    finally:
        # also runs on Ctrl-C and (run_single) SIGTERM so the container is not left behind.
        # Only one we created: `docker run` can have failed
        with defer_sigterm(signal.SIGINT):
            if docker_name in dh.started:
                try:
                    dh.stop_core(docker_name)
                except (sp.SubprocessError, OSError) as e:
                    logging.error("[-] %s: could not stop this container, it may still be running: %s",
                                  docker_name, docker_error(e))
                with contextlib.suppress(OSError):
                    os.unlink(os.path.join(dh.scratch, docker_name + ".status"))
        signal.pthread_sigmask(signal.SIG_SETMASK, old)      # else Python cannot end by SIGINT
    return code

def run_single(args):
    """runner() for one firmware, in this process: SIGTERM (the GUI's Stop) and
    SIGHUP end it through runner()'s cleanup, with exit status 143 or 129."""
    nohup = signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    raise_on_sigterm()
    if nohup:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    return runner(args)

def pool_worker():
    """Signals in a worker of the pool: Ctrl-C is main()'s, which then ends the
    workers with SIGTERM, and that goes through runner()'s cleanup."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    raise_on_sigterm()
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP})

def parse_firmware_list(lines):
    """Parse `brand,path` lines of a .list file; bad lines are skipped."""
    firmwares = []
    for no, line in enumerate(lines, 1):
        brand, sep, path = line.partition(',')
        if not sep or not brand.strip() or not path.strip():
            logging.warning("[-] list line %d skipped (expected 'brand,path'): %r", no, line)
            continue
        firmwares.append([brand, path])
    return firmwares

def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ARGUMENTS \
            or len(sys.argv) - 2 != len(ARGUMENTS[sys.argv[1]]):
        if len(sys.argv) > 1:
            logging.error("[-] Wrong option or number of arguments")
        print_usage(sys.argv[0])
        exit(int(ExitCode.USAGE))

    firmae_root=os.path.abspath('.')
    if sys.argv[1] in ['-ec', '-ea', '-er', '-ed']:
        try:
            hwmock_env_args(firmae_root)      # a bad setting stops here, before any container
            max_parallel()
            docker_limit_args()
            check_db_host()
            refuse_host_only_limits()
        except DockerSetupError as e:
            logging.error("[-] %s", e)
            exit(1)
        if not (os.path.isfile(sys.argv[-1]) or (sys.argv[1] in ['-ec', '-ea'] and os.path.isdir(sys.argv[-1]))):
            logging.error("[-] Can't find firmware file: %s", sys.argv[-1])
            exit(int(ExitCode.USAGE))

    try:
        dh = docker_helper(firmae_root, remove_image=False)
    except (sp.SubprocessError, OSError) as e:
        logging.error("[-] Docker is not available: %s", docker_error(e))
        exit(1)
    if sys.argv[1] in ['-ec', '-ea', '-er', '-ed']:
        dh.prune_logs()

    if sys.argv[1] in ['-ec', '-ea']:
        if not os.path.exists(os.path.join(firmae_root, "scratch")):
            os.mkdir(os.path.join(firmae_root, "scratch"))

        brand = sys.argv[2]
        mode = '-' + sys.argv[1][-1]
        firmware_path = os.path.abspath(sys.argv[3])
        if os.path.isfile(firmware_path) and not firmware_path.endswith('.list'):
            argv = (0, dh, mode, brand, firmware_path)
            code = run_single(argv)
            if code:
                exit(code)

        elif os.path.isfile(firmware_path) and firmware_path.endswith('.list') \
            or os.path.isdir(firmware_path):
            # TODO: check number of firmwares

            if os.path.isdir(firmware_path):
                firmwares = []
                # same order as firmware_list() in firmae/__main__.py
                for directory, sub_directory, filename_list in sorted(os.walk(firmware_path)):
                    for filename in sorted(filename_list):
                        firmwares.append([brand, os.path.join(directory, filename)])

            else:
                # this accepts firmware list file; file names need not be UTF-8
                with open(firmware_path, 'r', errors="surrogateescape") as f:
                    firmwares = f.read().splitlines()
                # docker takes a relative directory for the name of a volume
                firmwares = [[brand, os.path.abspath(path)] for brand, path in parse_firmware_list(firmwares)]

            if not firmwares:
                logging.error("[-] No firmware to process")
                exit(1)

            num_cores = mp.cpu_count()
            if len(firmwares) < num_cores:
                num_cores = len(firmwares)
            cap = max_parallel()            # FIRMAE_MAX_PARALLEL (validated above)
            if cap is not None and cap < num_cores:
                num_cores = cap

            logging.info("[*] Using %d cores ..." % (num_cores))
            t0 = time.time()

            # we end the workers with SIGTERM: accept it here too when our caller ignores it
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            raise_on_sigterm()
            p, results = None, []
            try:
                # A signal must not come up in the hooks of os.fork(): Python drops its exception
                # there, and a lock of logging stays taken. pool_worker() accepts them again, the
                # threads of the pool never do: one of them would take the signal, and p.join() go on
                with defer_sigterm(signal.SIGINT):
                    p = mp.Pool(num_cores, pool_worker)
                for idx, firmware in enumerate(firmwares):
                    brand, firmware = firmware
                    arg=(idx, dh, mode, brand, firmware)
                    results.append((firmware, p.apply_async(runner, args=(arg,))))
                    time.sleep(1)
                p.close()
                p.join()
            except (KeyboardInterrupt, SystemExit) as stop:
                # terminate() drops what is queued, sends each worker one SIGTERM (see
                # pool_worker()) and waits for it. Repeat that signal: Python ignores
                # the exception of its handler when it comes up in a __del__
                def end_workers(*_):
                    workers = mp.active_children()
                    for w in workers:
                        w.terminate()
                    if not workers:      # terminate() waits for a lock that one of them has taken along
                        signal.setitimer(signal.ITIMER_REAL, 0)
                        raise stop
                signal.signal(signal.SIGALRM, end_workers)
                if p is not None:
                    signal.setitimer(signal.ITIMER_REAL, 1, 1)
                    p.terminate()
                    p.join()
                    signal.setitimer(signal.ITIMER_REAL, 0)
                raise

            failed = []
            for firmware, res in results:
                try:
                    code = res.get()
                except Exception as e:
                    logging.error("[-] %s: worker error: %s", firmware, e)
                    code = int(ExitCode.INTERNAL)
                if code:
                    failed.append((firmware, code))

            logging.info("[*] Processing %d firmware done. (%0.4fs)",
                         len(firmwares), time.time() - t0)
            if failed:
                logging.error("[-] %d of %d firmware failed: %s",
                              len(failed), len(firmwares), ", ".join("%s (exit %d)" % f for f in failed))
                exit(failed[0][1])            # the first failure, like ./run.sh <directory>

    elif sys.argv[1] in ['-er', '-ed']:
        mode = '-' + sys.argv[1][-1]
        firmware_path = os.path.abspath(sys.argv[2])
        argv = (0, dh, mode, "auto", firmware_path)
        code = run_single(argv)
        if code:
            exit(code)

    elif sys.argv[1] in ['-c', '-s']:
        run = dh.run_command if sys.argv[1] == '-c' else dh.run_script
        cores = dh.get_container_list()
        if not cores:
            logging.error("[-] No running FirmAE container: nothing was run")
            exit(1)
        for core in cores:
            print(core)
            print(run(core, sys.argv[2]))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logging.error("[-] interrupted")
        # Still end by SIGINT (a shell sees 130), only without the traceback: after
        # a normal exit with 130 a shell loop around us would start the next run
        sys.excepthook = lambda *exc: None
        raise
