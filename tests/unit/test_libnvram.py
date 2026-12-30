"""Host checks for the file-backed guest NVRAM implementation."""
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest


@pytest.mark.linux
@pytest.mark.parametrize("defines", [[], ["-DNO_FTOK"]], ids=["semaphore", "no_ftok"])
def test_nvram_api(repo_root, tmp_path, defines):
    """no_ftok: a guest libc without ftok has no semaphore; every function, the
    override directory included, works unlocked."""
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("requires gcc")
    exe = tmp_path / "nvram-test"
    subprocess.run([cc, "-std=gnu11", "-g", "-O1"] + defines +
                   [str(repo_root / "tests/unit/nvram_driver.c"), "-o", str(exe)], check=True)
    env = dict(os.environ, FIRMAE_NVRAM="false")
    seconds = 0 if defines else int(os.environ.get("FIRMAE_TEST_NVRAM_SOAK_SECONDS", "0"))
    if not seconds:
        subprocess.run([exe], cwd=tmp_path, env=env, check=True, timeout=15)
        return
    assert 2 <= seconds <= 7 * 86400
    deadline = time.monotonic() + seconds + 30
    rss = []
    fds = []
    # The guest library traces each key operation. A multi-day soak must not
    # accumulate or capture a proportional log on the host.
    with subprocess.Popen([exe, str(seconds)], cwd=tmp_path, env=env,
                          stderr=subprocess.DEVNULL) as child:
        try:
            while child.poll() is None:
                assert time.monotonic() < deadline, "NVRAM driver timed out"
                try:
                    child.wait(timeout=min(15, seconds / 4))
                except subprocess.TimeoutExpired:
                    try:
                        with open(f"/proc/{child.pid}/statm") as statm:
                            resident = int(statm.read().split()[1])
                        count = len(os.listdir(f"/proc/{child.pid}/fd"))
                    except FileNotFoundError:
                        if child.poll() is None:
                            raise
                        break
                    if resident and count:
                        rss.append(resident * os.sysconf("SC_PAGE_SIZE") // 1024)
                        fds.append(count)
            assert child.returncode == 0
        finally:
            if child.poll() is None:
                child.kill()
    assert len(rss) >= 2
    print(f"{len(rss)} samples: RSS {min(rss)}..{max(rss)} KiB, "
          f"file descriptors {min(fds)}..{max(fds)}")
    assert max(rss) - min(rss) <= 4096
    assert max(fds) - min(fds) <= 4


@pytest.fixture(scope="module")
def nvram_tool(tmp_path_factory):
    """run(cwd, script): a shell script that uses "$NV op..." of nvram_driver.c on the
    real mount, in private user, mount, IPC and PID namespaces. $CRASH is the same
    program, but loading the defaults crashes it."""
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("requires gcc")
    top = tmp_path_factory.mktemp("nvram")
    (top / "store").mkdir()
    exe, crash = top / "nvram-tool", top / "nvram-crash"
    for out, defines in ((exe, []), (crash, ["-DBROKEN_TABLE"])):
        subprocess.run([cc, "-std=gnu11", "-g", "-O1", '-DMOUNT_POINT="%s/store/"' % top] + defines +
                       [str(Path(__file__).with_name("nvram_driver.c")), "-o", str(out)], check=True)
    # --kill-child: a process that hangs ends with the test
    unshare = (["unshare"] + ([] if os.geteuid() == 0 else ["--user", "--map-root-user"]) +
               ["--mount", "--ipc", "--pid", "--fork", "--kill-child"])

    def run(cwd, script, firmae="true", timeout=20):
        # the library creates /var/run/nvramd.pid: not on the host
        script = 'mount -t tmpfs tmpfs /var/run\nmounts() { grep -c " $STORE " /proc/mounts; }\n' + script
        env = dict(os.environ, FIRMAE_NVRAM=firmae, NV="%s ops" % exe, CRASH="%s ops" % crash,
                   STORE="%s/store" % top)
        res = subprocess.run(unshare + ["sh", "-euc", script], cwd=str(cwd), env=env, timeout=timeout,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        assert res.returncode == 0, res.stdout
        return res.stdout.splitlines()

    if shutil.which("unshare") is None or subprocess.run(
            unshare + ["sh", "-c", "mount -t tmpfs tmpfs /var/run"], capture_output=True).returncode:
        pytest.skip("requires unprivileged user namespaces")
    return run


@pytest.mark.linux
def test_names_that_are_no_keys_read_as_empty(nvram_tool, tmp_path):
    """Firmware uses the result of nvram_get("pci/1/1/macaddr") without a check."""
    ops = "plain get=pci/1/1/macaddr buf=pci/1/1/macaddr get= buf= match=pci/1/1/macaddr= " \
          "unset=pci/1/1/macaddr buf=missing buf=noinitrc set=pci/1/1/macaddr=x getint=pci/1/1/macaddr"
    assert nvram_tool(tmp_path, "$NV " + ops) == \
        ["1", "", "1 ", "", "1 ", "1", "1", "1 ", "0 untouched", "0", "0"]
    # without FIRMAE_NVRAM only the empty name, which opened the directory itself, reads as empty
    assert nvram_tool(tmp_path, "$NV plain get=a/b buf=a/b buf= buf=missing", firmae="false") == \
        ["1", "(null)", "0 untouched", "1 ", "0 untouched"]


@pytest.mark.linux
@pytest.mark.parametrize("proc", [True, False], ids=["proc", "no_proc"])
@pytest.mark.parametrize("call,ok", [("init", "1"), ("load", "1"), ("acos", "1"), ("envram", "0")])
def test_explicit_init_in_another_process_keeps_the_values(nvram_tool, tmp_path, call, ok, proc):
    out = nvram_tool(tmp_path, """
        PROC=%s
        [ "$PROC" = True ] || mount -t tmpfs tmpfs /proc
        $NV set=admin_pw=changed
        $NV %s get=admin_pw get=lan_if
        $NV get=admin_pw
        [ "$PROC" = True ] || umount /proc
        mounts
    """ % (proc, call))
    assert out == ["1", ok, "changed", "br0", "changed", "1"]


@pytest.mark.linux
def test_store_that_was_mounted_but_not_filled_gets_its_defaults(nvram_tool, tmp_path):
    """The first process died between the mount and the defaults."""
    out = nvram_tool(tmp_path, "mount -t tmpfs tmpfs $STORE; $NV get=lan_if; $NV init get=lan_if; mounts")
    assert out == ["br0", "1", "br0", "1"]


@pytest.fixture
def override(tmp_path):
    (tmp_path / "overrides").mkdir()
    (tmp_path / "overrides/rip_enable").write_text("fromoverride")


@pytest.mark.linux
def test_explicit_init_completes_the_defaults_after_a_crash(nvram_tool, tmp_path, override):
    """... without taking away what other processes have stored since."""
    out = nvram_tool(tmp_path, "$CRASH get=lan_if || echo crashed; $NV get=rip_enable set=mine=1; "
                               "$NV init get=rip_enable get=mine get=from_table; "
                               "$NV set=rip_enable=changed; $NV init get=rip_enable; mounts")
    assert out == ["crashed", "", "1", "1", "fromoverride", "1", "yes", "1", "1", "changed", "1"]


@pytest.mark.linux
@pytest.mark.parametrize("first", ["get=lan_if", "init"])
def test_defaults_that_crash_a_process_do_so_only_once(nvram_tool, tmp_path, override, first):
    out = nvram_tool(tmp_path, "$CRASH %s || echo crashed; $CRASH get=lan_if; "
                               "$CRASH init get=rip_enable; $CRASH init get=rip_enable" % first)
    assert out == ["crashed", "br0", "1", "fromoverride", "1", "fromoverride"]


@pytest.mark.linux
def test_clear_removes_the_keys_for_every_process(nvram_tool, tmp_path):
    """... and does not make the next process load the defaults again."""
    out = nvram_tool(tmp_path, "$NV set=a=1 clear count; $NV get=lan_if count set=lan_if=x reset get=lan_if get=a")
    assert out == ["1", "1", "1 0", "", "1 0", "1", "1", "br0", ""]


@pytest.mark.linux
def test_first_use_by_two_processes(nvram_tool, tmp_path):
    """One of them sets a value while the other one loads the defaults."""
    assert nvram_tool(tmp_path, "$NV race=60") == ["lost=0 mounts=0"]


@pytest.mark.linux
def test_signal_handler_may_use_nvram(nvram_tool, tmp_path):
    out = nvram_tool(tmp_path, "$NV get=lan_if signals; $NV get=counter")
    assert out == ["br0", "survived", "1"]


@pytest.mark.linux
def test_lock_is_not_held_while_printing(nvram_tool, tmp_path):
    """stderr may be a pipe that nobody reads."""
    (tmp_path / "overrides").mkdir()
    (tmp_path / "overrides/key").write_text("value")
    out = nvram_tool(tmp_path, "$NV watch init get=lan_if get=missing getint=lan_if set=a=1 set=a/b=1 setint=b=2 "
                               "unset=a match=b=2 count listadd=l=x listdel=l=x commit reset get=key watched")
    assert out[-2:] == ["value", "printed=1 held=0 blocked=0"]


@pytest.mark.linux
def test_numbers_are_the_same_for_integer_and_string_functions(nvram_tool, tmp_path):
    ops = "plain set=port=80 getint=port set=mtu=1500 getint=mtu set=text=br0 getint=text getint=missing " \
          "setint=n=5 get=n match=n=5 setint=zero=0 get=zero getint=zero count"
    assert nvram_tool(tmp_path, "$NV " + ops) == \
        ["1", "1", "80", "1", "1500", "1", "0", "0", "1", "5", "1", "1", "0", "0", "1 5"]


@pytest.mark.linux
def test_integers_survive_the_round_trip(nvram_tool, tmp_path):
    values = ["1", "-1", "255", "808464432", "-2147483648", "2147483647"]
    out = nvram_tool(tmp_path, "$NV plain " + " ".join("setint=n=%s getint=n apmibset=7=%s apmibget=7" % (v, v)
                                                        for v in values))
    assert out[1:] == [line for v in values for line in ("1", v, "1", "%s %s" % (v, v))]
    # a stored zero is not a missing value
    assert nvram_tool(tmp_path, "$NV plain apmibset=5=0 apmibget=5 apmibget=6") == ["1", "1", "1 0", "0 -99"]


@pytest.mark.linux
def test_formatted_value_survives_the_initialization(nvram_tool, tmp_path):
    """The first NVRAM call of a process loads the defaults from the firmware's files."""
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/nvram.default").write_text("wl_ssid=default\nwan_mode=dhcp\n")
    out = nvram_tool(tmp_path, "mount --bind etc /etc; $NV setf=wan_mode=pppoe get=wan_mode get=wl_ssid")
    assert out == ["0", "pppoe", "default"]


@pytest.mark.linux
def test_values_with_several_lines_and_long_lists(nvram_tool, tmp_path):
    out = nvram_tool(tmp_path, """$NV plain "set=k=one
two" "match=k=one
two" """)
    assert out == ["1", "1", "1"]
    # a list that the library can only read in part must not be written back
    long = "x" * 300
    out = nvram_tool(tmp_path, "$NV plain set=l=%s listdel=l=x listadd=l=y buf=l" % long)
    assert out == ["1", "1", "0", "0", "1 " + long]
