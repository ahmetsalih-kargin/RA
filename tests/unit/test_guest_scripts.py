"""scripts/network.sh and scripts/run_service.sh, run with busybox sh. /firmadyne is
a directory of the test, and its busybox a wrapper that answers for brctl, ip and
ps, notes what would change the network, and ends the script's endless loop."""
import shutil
import subprocess

import pytest

pytestmark = pytest.mark.linux

WRAPPER = """#!%(busybox)s sh
cd %(dir)s
case $1 in
  sleep) echo x >> sleeps
         if [ $(%(busybox)s wc -l < sleeps) -ge %(sleeps)d ]; then kill $PPID; fi ;;
  brctl) if [ "$2" = show ]; then cat bridges; else echo "$@" >> calls; fi ;;
  ip) echo "    inet 192.168.1.1/24 brd 192.168.1.255 scope global br0" ;;
  ifconfig) echo "$@" >> calls ;;
  ps) cat processes ;;
  which) exit 1 ;;
  *) exec %(busybox)s "$@" ;;
esac
"""


@pytest.fixture
def guest(repo_root, tmp_path):
    busybox = shutil.which("busybox")
    if not busybox:
        pytest.skip("requires busybox")

    def run(script, sleeps, **files):
        """Run it until its n-th sleep; files: contents of /firmadyne. Returns the logged calls."""
        for name, text in files.items():
            (tmp_path / name).write_text(text)
        wrapper = tmp_path / "busybox"
        wrapper.write_text(WRAPPER % {"busybox": busybox, "dir": tmp_path, "sleeps": sleeps})
        wrapper.chmod(0o755)
        copy = tmp_path / script
        copy.write_text((repo_root / "scripts" / script).read_text().replace("/firmadyne", str(tmp_path)))
        subprocess.run([busybox, "sh", str(copy)], cwd=str(tmp_path), timeout=20, capture_output=True,
                       env={"PATH": "/usr/bin:/bin", "FIRMAE_NET": "true", "FIRMAE_ETC": "true"})
        calls = tmp_path / "calls"
        return calls.read_text().splitlines() if calls.exists() else []
    return run


HEADER = "bridge name\tbridge id\t\tSTP enabled\tinterfaces\n"
FIRST = HEADER + "br0\t\t8000.525400123456\tno\t\teth1\nbr1\t\t8000.525400123457\tno\t\teth0\n\t\t\t\t\t\t\teth2\n"
LATER = HEADER + "br0\t\t8000.525400123456\tno\t\teth1\nbr1\t\t8000.525400123457\tno\t\teth2\n\t\t\t\t\t\t\teth0\n"
VLAN = HEADER + "br0\t\t8000.525400123456\tno\t\teth1\nbr1\t\t8000.525400123457\tno\t\teth0.2\n"
EMPTY = HEADER + "br0\t\t8000.000000000000\tno\n"


@pytest.mark.parametrize("action,address", [("bridge", "192.168.1.1"), ("bridgereload", "192.168.0.1")])
@pytest.mark.parametrize("bridges,detach", [(FIRST, ["brctl delif br1 eth0"]), (LATER, ["brctl delif br1 eth0"]),
                                            (VLAN, []), (EMPTY, [])], ids=["first", "later", "vlan", "empty"])
def test_eth0_leaves_the_bridge_it_is_in(guest, action, address, bridges, detach):
    """brctl show prints the name of a bridge only next to its first interface."""
    calls = guest("network.sh", 4, network_type=action, net_bridge="br0", net_interface="eth0", bridges=bridges)
    assert calls == detach + ["ifconfig br0 " + address, "brctl addif br0 eth0", "ifconfig eth0 0.0.0.0 up"]


@pytest.mark.parametrize("arguments", ["", " -f /etc/lighttpd/lighttpd.conf"])
@pytest.mark.parametrize("running,starts", [(True, 1), (False, 4)])
def test_service_is_restarted_only_if_it_is_gone(guest, tmp_path, arguments, running, starts):
    server = tmp_path / "lighttpd"
    server.write_text("#!/bin/sh\necho \"start $*\" >> %s/calls\n" % tmp_path)
    server.chmod(0o755)
    command = str(server) + arguments
    processes = "  PID USER       VSZ STAT COMMAND\n    1 0         1000 S    init\n"
    if running:
        processes += "  200 0         2000 S    %s\n" % command
    calls = guest("run_service.sh", 5, service=command, service_name="lighttpd", processes=processes)
    assert calls == ["start" + (arguments or " ")] * starts
