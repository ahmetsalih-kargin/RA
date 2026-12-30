"""scripts/run_mode.sh analyze (TAP images): the tools attack the guest's address
as root, and without the emulation that address can be a real device, e.g. the
user's router. They start only against this run's emulation, their traffic is
confined to its TAP, they stop with it, and nothing of them stays behind.

ip, iptables, curl and QEMU are stubs, the target is a documentation address.
unshare is the real one, in a user namespace (no root needed)."""

import fcntl
import os
import shutil
import signal
import subprocess
import sys
import time

import pytest

pytestmark = pytest.mark.linux

IP = "192.0.2.7"
UNSHARE = ["/usr/bin/unshare", "--user", "--map-root-user"]

IPTABLES = r'''
echo "iptables $*" >> "$T_LOG"
[ "$1" = -w ] && shift 2
op=$1; chain=$2; shift 2
case "$op" in
  -I) [ -z "${NO_REJECT:-}" ] || { echo "No chain/target/match by that name." >&2; exit 1; }
      { echo "$chain $*"; cat "$T_RULES"; } > "$T_RULES.new"; mv "$T_RULES.new" "$T_RULES";;
  -D) grep -qxF -- "$chain $*" "$T_RULES" || exit 1
      grep -vxF -- "$chain $*" "$T_RULES" > "$T_RULES.new"; mv "$T_RULES.new" "$T_RULES";;
  -L) grep "^$chain " "$T_RULES" | while read -r _ _ dst not rest; do
          if [ "$not" = "!" ]; then read -r _ out _ _ _ tag _ <<< "$rest"; echo -n "  3  180 REJECT  0  --  *  !$out"
          else read -r out _ _ _ tag _ <<< "$rest"; echo -n "  5  300 ACCEPT  0  --  *  $out"; fi
          echo "  0.0.0.0/0  $dst  /* $tag */"
      done;;
esac
exit 0
'''
# T_FIB: the route of the host that `fibmatch` finds. T_TAP: a device of another
# image that has the address too. T_LINKS: all devices of that image. The guest is on
# the link until $T_DIR/guest_gone exists; NO_PING: it answers ARP only
IP_TOOL = r'''
case "$*" in
  "-4 route get fibmatch "*) echo "${T_FIB:-}";;
  "-4 route get "*) echo "$4 dev ${T_DEV:-%(tap)s} src 192.0.2.1";;
  "-4 -o addr show") echo "7: %(tap)s    inet 192.0.2.6 peer %(ip)s/32 scope global %(tap)s"
      [ -z "${T_TAP:-}" ] || echo "9: $T_TAP    inet 192.0.2.6 peer %(ip)s/32 scope global noprefixroute $T_TAP";;
  "-o link show") for LINK in eth0 %(tap)s ${T_LINKS:-}; do
          echo "$((++N)): $LINK: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP"; done;;
  "-4 neigh show to %(ip)s dev %(tap)s")
      if [ -e "$T_DIR/guest_gone" ]; then echo "%(ip)s FAILED"; else echo "%(ip)s lladdr 52:54:00:12:34:56 STALE"; fi;;
  "addr add "*) echo "ip $*" >> "$T_LOG";;
  *) echo "unexpected: ip $*" >> "$T_LOG"; exit 1;;
esac
'''
# PING_EVERY=<n>: only every nth ping is answered (no ARP answer in between)
PING = r'''
echo "ping $*" >> "$T_LOG"
[ -z "${PING_EVERY:-}" ] || {
    if (( $(grep -c "^ping " "$T_LOG") % PING_EVERY )); then touch "$T_DIR/guest_gone"; else rm -f "$T_DIR/guest_gone"; fi; }
[ -z "${NO_PING:-}" ] && [ ! -e "$T_DIR/guest_gone" ]
'''
# a tool in a session of its own outlives a kill of the process group
TOOLS = r'''
echo "tools $*" >> "$T_LOG"
echo "limit $FIRMAE_GUEST_LIMIT" >> "$T_LOG"
echo "rules: $(cat "$T_RULES")" >> "$T_LOG"
mkdir -p "$T_DIR/analysis_log"; echo "nmap 0" > "$T_DIR/analysis_log/steps"
/usr/bin/setsid bash -c 'while [ ! -e "$T_DIR/test_over" ]; do echo "tool alive" >> "$T_LOG"; /bin/sleep 0.05; done' tool-of-this-test &
[ -z "${KILL_QEMU:-}" ] || { /bin/sleep 0.5; touch "$T_DIR/qemu_dies"; }
[ -z "${LOSE_GUEST:-}" ] || touch "$T_DIR/guest_gone"
while [ "$(grep -c "^ping " "$T_LOG")" -lt "${TOOLS_PINGS:-0}" ]; do /bin/sleep 0.05; done
/bin/sleep "${TOOLS_RUN:-1}"
echo true > "${FIRMAE_ANALYSIS_RESULT:-$T_DIR/analysis_log/result}"
echo "tools done" >> "$T_LOG"
'''
QEMU = 'echo "emulation" >> "$T_LOG"\n' \
       'exec -a "${QEMU_NAME:-qemu-system-mipsel}" bash -c \'while [ ! -e "$T_DIR/qemu_dies" ] && [ ! -e "$T_DIR/test_over" ]; do /bin/sleep 0.05; done\' ' \
       '_ -drive "if=ide,format=raw,file=$T_DIR/image.raw"\n'


class World:
    def __init__(self, repo_root, tmp_path):
        self.root = root = tmp_path / "FirmAE"
        self.work = work = root / "scratch" / "9"
        work.mkdir(parents=True)
        (root / "scripts").mkdir()
        (root / "analyses").mkdir()
        shutil.copy(repo_root / "firmae.config", root)
        shutil.copy(repo_root / "scripts/run_mode.sh", root / "scripts")
        self.bindir = tmp_path / "bin"
        self.bindir.mkdir()
        self.log, self.rules, self.out = tmp_path / "log", tmp_path / "rules", tmp_path / "out"
        self.log.write_text("")
        self.rules.write_text("")
        (work / "isDhcp").write_text("false")
        (work / "ip").write_text(IP + "\n")
        (work / "image.raw").write_text("")
        (work / "analysis_log").mkdir()
        (work / "analysis_log/result").write_text("true\n")         # of an earlier run
        self.env = dict(os.environ, PATH="%s:%s" % (self.bindir, os.environ["PATH"]),
                        T_LOG=str(self.log), T_RULES=str(self.rules), T_DIR=str(work))
        self.env.pop("FIRMAE_DOCKER", None)
        self.prefix = self.bash("tap_prefix 9").stdout
        self.stub(self.bindir / "iptables", IPTABLES)
        self.stub(self.bindir / "ip6tables", "exit 1")
        self.stub(self.bindir / "ip", IP_TOOL % {"tap": self.prefix + "0.1", "ip": IP})
        self.stub(self.bindir / "curl", 'echo "curl ${@: -1}" >> "$T_LOG"; [ -z "${WEB_DOWN:-}" ]')
        self.stub(self.bindir / "ping", PING)
        self.stub(self.bindir / "sleep", "exec /bin/sleep 0.05")
        self.stub(self.bindir / "unshare", 'exec %s "$@"' % " ".join(UNSHARE))
        self.stub(work / "run_analyze.sh", QEMU)
        self.stub(root / "analyses/analyses_all.sh", TOOLS)

    @staticmethod
    def stub(path, body):
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(0o755)

    def bash(self, script, **extra):
        return subprocess.run(["bash", "-c", "source ./firmae.config && " + script], cwd=self.root,
                              env=dict(self.env, **extra), capture_output=True, text=True, timeout=60)

    def start(self, web="true", **extra):
        return subprocess.Popen(["bash", "scripts/run_mode.sh", "analyze", "9", "mipsel", "brand", IP, web,
                                 "true", "127.0.0.1"], cwd=self.root, env=dict(self.env, **extra), text=True,
                                stdin=subprocess.DEVNULL, stdout=self.out.open("w"), stderr=subprocess.STDOUT,
                                start_new_session=True)

    def analyze(self, **extra):
        p = self.start(**extra)
        p.wait(timeout=60)
        return p.returncode, self.out.read_text()

    def lines(self):
        return self.log.read_text().splitlines()

    def wait_for(self, line, timeout=30):
        end = time.monotonic() + timeout
        while line not in self.lines():
            assert time.monotonic() < end, (line, self.lines())
            time.sleep(0.05)

    def recorded(self):
        return tuple((self.work / "analysis_log" / f).read_text().split("\n")[:-1] for f in ("steps", "result"))

    def rule(self):
        return "OUTPUT -d %s ! -o %s+ -m comment --comment firmae:%s -j REJECT" % (IP, self.prefix, self.prefix)

    def assert_clean(self):
        """No tool alive, no emulation, no rule."""
        before = self.lines().count("tool alive")
        time.sleep(0.5)
        assert self.lines().count("tool alive") == before
        assert self.bash("qemu_pids 9").stdout == ""
        assert self.rules.read_text() == ""


@pytest.fixture
def world(repo_root, tmp_path):
    if subprocess.run(UNSHARE + ["--pid", "--fork", "--mount-proc", "true"], capture_output=True).returncode:
        pytest.skip("no unprivileged user namespaces here")
    w = World(repo_root, tmp_path)
    yield w
    (w.work / "test_over").touch()       # nothing outlives a failed test either


def test_the_tools_run_confined_and_the_result_is_published(world):
    rc, out = world.analyze()
    assert rc == 0, out
    log = world.lines()
    installed = next(i for i, c in enumerate(log) if " -I OUTPUT " in c)
    removed = next(i for i, c in enumerate(log) if " -D OUTPUT " in c)
    assert installed < log.index("emulation") < log.index("tools 9 brand %s 127.0.0.1" % IP) < removed
    assert "rules: " + world.rule() in log
    assert not any(c.startswith("tool") for c in log[removed:])
    assert world.recorded() == (["nmap 0"], ["true"])
    assert "rejected (iptables OUTPUT): 3" in (world.work / "isolation").read_text()
    world.assert_clean()


@pytest.mark.parametrize("case,extra,code,message", [
    ("emulation ends", {}, 50, "The emulation ended before its web service answered"),
    ("web down", {"WEB_DOWN": "1"}, 50, "Web unreachable"),
    ("no QEMU", {"QEMU_NAME": "something-else"}, 50, "Web unreachable"),
    ("other route", {"T_DEV": "eth0"}, 60, IP + " is reached through eth0, not through this image's TAP"),
])
def test_without_this_images_emulation_no_tool_starts(world, case, extra, code, message):
    if case == "emulation ends":
        world.stub(world.work / "run_analyze.sh", "exit 1")
    with open(world.root / "firmae.config", "a") as f:
        f.write("CHECK_TIMEOUT=1\n")
    rc, out = world.analyze(**extra)
    assert rc == code and message in out, out
    assert not any(c.startswith("tool") for c in world.lines())
    assert world.recorded() == (["emulation %d" % code], ["false"])       # not the old "true"
    world.assert_clean()


@pytest.mark.parametrize("case,extra,reason", [
    ("rule fails", {"NO_REJECT": "1"}, "iptables: No chain/target/match by that name."),
    ("own address", {"T_DEV": "lo"}, "it is an address of this host"),
    ("route of another image", {"T_DEV": "f012345670.1"},
     "another FirmAE emulation uses this address (device f012345670.1, not an image of this installation)"),
    # its TAP has no route, because the host's network has the address as well
    ("address of another image", {"T_DEV": "eth0", "T_TAP": "f012345670.1"},
     "another FirmAE emulation uses this address (device f012345670.1, not an image of this installation)"),
    ("rule of another image", {"T_DEV": "eth0"}, "another FirmAE analysis uses this address "
     "(iptables OUTPUT rule firmae:f01234567, not an image of this installation)"),
])
def test_an_address_that_cannot_be_confined_is_refused_before_the_emulation(world, case, extra, reason):
    other = world.rule().replace(world.prefix, "f01234567") + "\n"
    if case == "rule of another image":
        world.rules.write_text(other)
    rc, out = world.analyze(T_LINKS="f012345670 f012345670.1@f012345670 f012345672 f0123456f0", **extra)
    assert rc == 60 and "cannot confine the traffic for %s" % IP in out and reason in out, out
    if "not an image" in reason:                  # no IID for delete.sh: the exact commands
        commands = "sudo ip link delete f012345670; sudo ip link delete f012345672\n"
        if case == "rule of another image":
            commands = "sudo iptables -D " + other
        assert "; if it is not running any more: " + commands in out, out
    log = world.lines()
    assert "emulation" not in log and not any(c.startswith(("tool", "curl")) for c in log)
    assert world.recorded() == (["emulation 60"], ["false"])
    assert world.rules.read_text() == (other if case == "rule of another image" else "")


@pytest.mark.parametrize("running", ["", "lock", "process"])
def test_a_rule_that_a_killed_analysis_of_another_image_left_is_removed(world, running):
    other = world.root / "scratch" / "10"
    other.mkdir()
    prefix = world.bash("tap_prefix 10").stdout
    rule = world.rule().replace(world.prefix, prefix) + "\n"
    world.rules.write_text(rule)
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)" if running == "process" else "",
                                str(other / "image.raw")])
    if running != "process":
        process.wait()
    with open(other / ".firmae.lock", "w") as lock:
        if running == "lock":       # the pipeline, run_mode.sh and the tools hold it
            fcntl.flock(lock, fcntl.LOCK_EX)
        rc, out = world.analyze()
    process.kill()
    process.wait()
    if running:
        assert rc == 60 and "(iptables OUTPUT rule firmae:%s, image 10)" % prefix in out, out
        assert "scripts/delete.sh <IID>" in out
        assert world.rules.read_text() == rule
    else:
        assert rc == 0 and world.recorded() == (["nmap 0"], ["true"]), out
        world.assert_clean()


@pytest.mark.parametrize("links,commands", [
    ("", ""),
    ("f012345670", "sudo ip link delete f012345670"),
    ("f012345671.20@f012345671 f012345671", "sudo ip link delete f012345671"),    # the first one is deleted already
    ("f012345670 f012345671", "sudo ip link delete f012345670; sudo ip link delete f012345671"),
])
def test_an_exception_without_its_device_does_not_block_the_address(world, links, commands):
    """The rule of add_guest_address, left by a killed emulation whose directory
    was deleted by hand: nothing can tell any more which image it was."""
    rule = world.rule().replace(world.prefix, "f01234567").replace("! ", "").replace("REJECT", "ACCEPT") + "\n"
    world.rules.write_text(rule)
    res = world.bash("drop_leftover_rules %s" % IP, T_LINKS=links)
    assert res.stderr == ""
    if links:
        assert res.returncode == 1 and "firmae:f01234567, not an image of this installation" in res.stdout
        assert res.stdout.endswith("\n%s\n" % commands)       # after them the rule goes as below
        assert world.rules.read_text() == rule
    else:
        assert res.returncode == 0 and res.stdout == "" and world.rules.read_text() == ""


@pytest.mark.parametrize("missing,reason", [
    ("ip", "the recorded guest address is not an IPv4 address"),
    ("result.new", "The analysis tools stopped with an error"),
])
def test_a_missing_file_ends_with_a_result_too(world, missing, reason):
    if missing == "ip":
        (world.work / "ip").unlink()
    else:
        world.stub(world.root / "analyses/analyses_all.sh", "exit 0")
    rc, out = world.analyze()
    assert rc == 60 and reason in out, out
    assert world.recorded() == (["emulation 60"], ["false"])
    world.assert_clean()


def test_the_tools_stop_with_the_emulation(world):
    rc, out = world.analyze(KILL_QEMU="1", TOOLS_RUN="40")
    assert rc == 0 and "The emulation ended during the analysis" in out, out
    log = world.lines()
    assert "tools done" not in log
    assert not any(c.startswith("tool") for c in log[next(i for i, c in enumerate(log) if " -D OUTPUT " in c):])
    assert world.recorded() == (["nmap 0", "emulation 50"], ["partial"])
    world.assert_clean()


@pytest.mark.parametrize("time_web,limit", [
    (None, 120), ("", 120), ("-1", 120), ("None", 120), ("1e3", 120), ("7 8", 120), (".019", 120), ("0", 120),
    ("38.514", 120), ("40.9", 120), ("41", 122), ("089.2", 218), ("130.5", 300), ("355.1", 360), ("9999999", 120),
])
def test_the_limit_for_a_silent_guest_follows_its_start_time(world, time_web, limit):
    """A healthy guest that reboots is away for as long as its start takes."""
    if time_web is not None:
        (world.work / "time_web").write_text(time_web + "\n")
    res = world.bash("set -eu; guest_limit 9")
    assert (res.returncode, res.stdout, res.stderr) == (0, "%d\n" % limit, "")
    assert world.bash("CHECK_TIMEOUT=60; guest_limit 9").stdout == "120\n"        # FIRMAE_ETC=false


@pytest.mark.parametrize("run,time_web,limit", [("40", None, 120), ("0", None, 120), ("40", "80.25", 200)])
def test_the_tools_stop_when_the_guest_leaves_the_network(world, run, time_web, limit):
    """Seen: a request made a firmware drop its own address while QEMU went on.
    TOOLS_RUN=0: the tools are done before that is certain."""
    if time_web:
        (world.work / "time_web").write_text(time_web + "\n")
    rc, out = world.analyze(LOSE_GUEST="1", TOOLS_RUN=run)
    assert rc == 0 and "The guest left the network during the analysis" in out, out
    assert "no answer to ping or ARP for %d seconds" % limit in out and "The emulation ended" not in out
    assert "limit %d" % limit in world.lines()    # the tools can wait for less than that
    assert ("tools done" in world.lines()) == (run == "0")
    assert world.recorded() == (["nmap 0", "guest 50"], ["partial"])
    log = world.lines()
    pings = [c for c in log[next(i for i, c in enumerate(log) if c.startswith("tools ")):] if c.startswith("ping ")]
    assert set(pings) == {"ping -c 1 -W 1 -I %s0.1 %s" % (world.prefix, IP)}
    assert len(pings) >= limit / 5                # each silent one stands for five seconds
    world.assert_clean()


@pytest.mark.parametrize("extra,time_web", [
    ({"NO_PING": "1"}, "38.5"),                   # a firewall in the guest: it still answers ARP
    ({"PING_EVERY": "20"}, "38.5"),               # away for 95 seconds, again and again
    ({"PING_EVERY": "35"}, "80.25"),              # for 170 seconds, but its first start took 100
], ids=["no ping", "comes back", "starts slowly"])
def test_a_guest_that_is_only_slow_or_silent_is_analyzed_to_the_end(world, extra, time_web):
    (world.work / "time_web").write_text(time_web + "\n")
    rc, out = world.analyze(TOOLS_PINGS="60", TOOLS_RUN="0", **extra)
    assert rc == 0 and "left the network" not in out, out
    assert "tools done" in world.lines() and world.recorded() == (["nmap 0"], ["true"])
    world.assert_clean()


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP, signal.SIGINT])
def test_a_signal_to_the_shell_alone_leaves_nothing(world, sig):
    p = world.start(TOOLS_RUN="40")
    world.wait_for("tool alive")
    start = time.monotonic()
    p.send_signal(sig)
    p.wait(timeout=60)
    assert p.returncode == 128 + sig and time.monotonic() - start < 15
    assert not (world.work / "analysis_log/result").exists()
    world.assert_clean()


def test_sigkill_ends_the_tools_and_the_next_run_removes_the_rule(world):
    p = world.start(TOOLS_RUN="40")
    world.wait_for("tool alive")
    p.kill()
    p.wait(timeout=60)
    time.sleep(0.5)
    before = len(world.lines())
    time.sleep(0.5)
    assert len(world.lines()) == before          # no tool, and nobody watches the guest any more
    assert world.rules.read_text() == world.rule() + "\n"
    # emulate.sh leaves it alone (the tools can still run), delete.sh and
    # release_emulation, with which every run starts, do not
    assert world.bash("unisolate_guest_network 9 keep-analysis").returncode == 0
    assert world.rules.read_text() == world.rule() + "\n"
    assert world.bash("QEMU_STOP_GRACE=1; release_emulation 9").returncode == 0
    world.assert_clean()


# ---------------------------------------------------------------- the guest's address on the host

ADD = "add_guest_address 9 ${P}0 192.0.2.6 %s" % IP


@pytest.mark.parametrize("route,own", [
    ("", True),
    ("default via 10.9.9.1 dev eth0", True),
    ("192.0.0.0/20 dev eth0 proto kernel scope link src 192.0.2.50", True),
    ("192.0.2.0/24 via 10.9.9.1 dev eth0 metric 100", True),
    ("%s dev f012345670 proto kernel scope link src 192.0.2.6" % IP, True),       # another emulation: behind it
    ("%s dev f012345670.2 proto kernel scope link src 192.0.2.6" % IP, True),
    # the host's own network: it won against the TAP's /24, and does against this route
    ("192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.50", False),
    ("192.0.2.0/28 dev eth0 metric 100", False),
    ("%s via 10.9.9.1 dev eth0 metric 5" % IP, False),
])
def test_only_the_guests_address_is_routed_to_the_tap(world, route, own):
    """A /24 on the TAP captured the host's traffic to the guest's neighbours,
    and the guest chooses its address (8.8.8.1: 8.8.8.8 was gone)."""
    res = world.bash("P=$(tap_prefix 9); %s keep" % ADD, T_FIB=route)
    assert res.returncode == 0 and res.stderr == ""
    call = "ip addr add 192.0.2.6 peer %s dev %s0" % (IP, world.prefix)
    assert world.lines() == ["iptables -w 5 -L OUTPUT -v -n -x", call + ("" if own else " noprefixroute")]
    assert ("this host's network has the address %s too" % IP in res.stdout) == (not own)
    # FIRMAE_NET=false: the guest gets the route in any case
    world.log.write_text("")
    assert world.bash("P=$(tap_prefix 9); %s ''" % ADD, T_FIB=route).returncode == 0
    assert world.lines()[-1] == call


@pytest.mark.parametrize("keep", ["keep", ""])
def test_an_address_of_the_host_itself_is_named_as_such(world, keep):
    """The guest's answers would come from an address of the host: the kernel drops
    them, so the web check does not reach the guest either."""
    local = "local %s dev eth0 table local proto kernel scope host src %s" % (IP, IP)
    res = world.bash("P=$(tap_prefix 9); %s '%s'" % (ADD, keep), T_FIB=local, T_DEV="lo")
    assert res.returncode == 0 and res.stderr == ""
    assert res.stdout == "Note: %s is an address of this host; nothing here can reach the guest, " \
                         "the web check included\n" % IP
    assert world.lines()[-1].endswith("dev %s0%s" % (world.prefix, " noprefixroute" if keep else ""))


def test_an_emulation_and_an_analysis_do_not_miss_each_other(world):
    """Both look for the other one's address or rule before they add their own."""
    script = 'P=$(tap_prefix 9); %s keep; for f in /proc/$$/fd/*; do readlink "$f"; done' % ADD
    with open("/proc/self/ns/net") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        p = subprocess.Popen(["bash", "-c", "source ./firmae.config && " + script], cwd=world.root, env=world.env,
                             stdout=subprocess.PIPE, text=True)
        time.sleep(0.7)
        waiting = p.poll() is None and world.lines() == []
    out = p.communicate(timeout=30)[0]
    assert waiting and world.lines()[-1].startswith("ip addr add ")
    assert "net:[" not in out                     # QEMU, a child of that shell, does not get the lock
    # a start does not depend on it
    world.log.write_text("")
    world.stub(world.bindir / "flock", "exit 1")
    assert world.bash("P=$(tap_prefix 9); %s keep" % ADD).returncode == 0
    assert world.lines()[-1].startswith("ip addr add ")


@pytest.mark.parametrize("device,mode", [("eth0", "2\n"), ("f012345670", "2\n"), (None, "1\n")])
def test_answers_of_a_guest_without_the_route_pass_the_reverse_path_filter(world, device, mode):
    knob = world.work / "conf" / (world.prefix + "0.1") / "rp_filter"
    knob.parent.mkdir(parents=True)
    knob.write_text("1\n")
    res = world.bash("P=$(tap_prefix 9); IPV4_CONF=$T_DIR/conf; %s keep" % ADD.replace("}0 ", "}0.1 "),
                     **({"T_DEV": device} if device else {}))
    assert res.returncode == 0 and res.stderr == "" and knob.read_text() == mode


def test_a_guest_is_checked_while_another_image_with_its_address_is_analyzed(world):
    """The rule of that analysis rejects everything not leaving through its own
    TAP: our probes, bound to this image's TAP, get an exception above it. There
    is no route, so nothing else (the other image's tools!) can use it."""
    other = world.rule().replace(world.prefix, "f01234567") + "\n"
    world.rules.write_text(other)
    res = world.bash("P=$(tap_prefix 9); %s keep" % ADD)
    assert res.returncode == 0 and "another image with the address %s is being analyzed" % IP in res.stdout
    assert world.lines()[-1].endswith("dev %s0 noprefixroute" % world.prefix)
    accept = "OUTPUT -d %s -o %s+ -m comment --comment firmae:%s -j ACCEPT\n" % (IP, world.prefix, world.prefix)
    assert world.rules.read_text() == accept + other
    # it goes with this emulation, also when that leaves the analysis rule alone
    assert world.bash("unisolate_guest_network 9 keep-analysis").returncode == 0
    assert world.rules.read_text() == other
    # this image's own analysis: nothing special
    world.rules.write_text(world.rule() + "\n")
    assert world.bash("P=$(tap_prefix 9); %s keep" % ADD).returncode == 0
    assert world.lines()[-1].endswith("dev %s0" % world.prefix) and world.rules.read_text() == world.rule() + "\n"


def test_the_exception_is_not_counted_as_rejected_packets(world):
    world.rules.write_text(world.rule().replace("! ", "").replace("REJECT", "ACCEPT") + "\n" + world.rule() + "\n")
    assert world.bash("unisolate_guest_network 9").returncode == 0
    assert world.rules.read_text() == ""
    assert (world.work / "isolation").read_text().count("rejected (iptables OUTPUT)") == 1


def test_release_removes_only_the_rule_of_this_image(world):
    other = world.rule().replace(world.prefix, "f01234567") + "\n"
    world.rules.write_text(other)
    assert world.bash("confine_analysis 9 198.51.100.3 && confine_analysis 9 198.51.100.4", T_DEV="eth0").returncode == 0
    assert sorted(world.rules.read_text().splitlines()) == sorted([other.strip(), world.rule().replace(IP, "198.51.100.4")])
    assert world.bash("unisolate_guest_network 9").returncode == 0
    assert world.rules.read_text() == other
    for bad in ("", "None", "192.0.2.7 -j ACCEPT", "::1", "192.0.2"):
        assert world.bash('confine_analysis 9 "$BAD"', BAD=bad).returncode != 0
    assert world.rules.read_text() == other
