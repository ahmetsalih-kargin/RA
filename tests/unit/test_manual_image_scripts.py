"""scripts/delete.sh, mount.sh and umount.sh act on the image they are given and
on no other one. Loop devices, mounts and the database are stubs."""

import os
import shutil
import subprocess

import pytest

pytestmark = pytest.mark.linux

PUBLISHED = (".tar.gz", ".kernel", ".md5")       # images/<IID>.*
RECORD = 'echo "$(basename "$0") $*" >> "$STATE/calls"\n'
STUBS = {
    "sudo": 'exec "$@"',
    # loops: one "<device> <image>" per line; mounts: "<device> <directory> <options>"
    "losetup": r'''
case "$1" in
    --find) n=$(( $(cat "$STATE/next") + 1 )); echo $n > "$STATE/next"
            echo "/dev/loop$n ${!#}" >> "$STATE/loops"; echo "/dev/loop$n" ;;
    -j) while read -r dev img; do [ "$img" != "$2" ] || echo "$dev: []: ($img)"; done < "$STATE/loops" ;;
    -d) grep -v "^$2 " "$STATE/loops" > "$STATE/new"; mv "$STATE/new" "$STATE/loops" ;;
esac''',
    "mount": r'''
[ ! -e "$STATE/mount-fails" ] || exit 32
opts=none; [ "$1" != -o ] || { opts=$2; shift 2; }
echo "$1 ${2%/} $opts" >> "$STATE/mounts"''',
    "umount": r'''
grep -q "^$1 \|^[^ ]* ${1%/} " "$STATE/mounts" || exit 32
grep -v "^$1 \|^[^ ]* ${1%/} " "$STATE/mounts" > "$STATE/new"; mv "$STATE/new" "$STATE/mounts"''',
    "mountpoint": r'''grep -q "^[^ ]* ${2%/} " "$STATE/mounts"''',
    # what the old scripts used: /dev/mapper is the host's, never touched here
    "kpartx": "exit 0",
    "dmsetup": "exit 0",
    "udevadm": "exit 0",
    "sleep": "exit 0",
    "psql": "exit 0",
    "ip": "exit 0",
    "iptables": "exit 1",
    "ip6tables": "exit 1",
}


class Install:
    def __init__(self, repo_root, tmp_path):
        self.root, self.state, bindir = tmp_path / "FirmAE", tmp_path / "state", tmp_path / "bin"
        for d in (self.root / "scripts", self.root / "images", self.state, bindir):
            d.mkdir(parents=True)
        for name in ("delete.sh", "mount.sh", "umount.sh"):
            shutil.copy(str(repo_root / "scripts" / name), str(self.root / "scripts"))
        # no root and no block devices here
        config = (repo_root / "firmae.config").read_text(encoding="utf-8")
        (self.root / "firmae.config").write_text(
            config + "\ncheck_root () { return 1; }\npartition_ready () { true; }\n", encoding="utf-8")
        for name, body in STUBS.items():
            (bindir / name).write_text("#!/bin/bash\n" + ("" if name in ("sudo", "sleep") else RECORD) + body + "\n")
            (bindir / name).chmod(0o755)
        for name, text in (("next", "0"), ("loops", ""), ("mounts", ""), ("calls", "")):
            (self.state / name).write_text(text)
        self.env = dict(os.environ, PATH="%s:%s" % (bindir, os.environ["PATH"]), STATE=str(self.state))
        self.env.pop("FIRMAE_DOCKER", None)

    def image(self, iid):
        work = self.root / "scratch" / iid
        work.mkdir(parents=True)
        for path in [work / "image.raw", work / "firmware.md5"] + [
                self.root / "images" / (iid + suffix) for suffix in PUBLISHED]:
            path.write_text("")
        return work

    def run(self, script, *args, cwd="."):
        script = "./scripts/" + script if cwd == "." else "./" + script
        return subprocess.run(["bash", script] + list(args), cwd=str(self.root / cwd), env=self.env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)

    def lines(self, name):
        return (self.state / name).read_text().splitlines()


@pytest.fixture
def install(repo_root, tmp_path):
    return Install(repo_root, tmp_path)


# ---------------------------------------------------------------- delete.sh

def _files(install):
    return sorted(os.listdir(str(install.root / "images")) + os.listdir(str(install.root / "scratch")))


@pytest.mark.parametrize("iid", ["07", "007", "+7", "-7", " 7", "7 ", "7x", "0x7", "1e1", "", "7\n", "99999999999"])
def test_delete_refuses_what_is_not_the_plain_id(install, iid):
    """`delete.sh 07` deleted the database row of image 7, left scratch/7 and
    images/7.* where they were and said "Done"."""
    install.image("7")
    before = _files(install)
    res = install.run("delete.sh", iid)
    assert res.returncode == 1 and "Usage: " in res.stdout and "Done" not in res.stdout
    assert install.lines("calls") == []
    assert _files(install) == before


def test_delete_without_an_id_prints_the_usage(install):
    res = install.run("delete.sh")
    assert res.returncode == 1 and "Usage: " in res.stdout
    assert install.lines("calls") == []


@pytest.mark.parametrize("iid", ["0", "7", "10"])
def test_delete_removes_the_row_and_the_files_of_the_id(install, iid):
    for i in ("0", "7", "10", "70"):
        install.image(i)
    res = install.run("delete.sh", iid)
    assert res.returncode == 0, res.stdout + res.stderr
    assert [c for c in install.lines("calls") if c.startswith("psql ")][0].endswith("DELETE from image WHERE id=%s;" % iid)
    assert _files(install) == sorted(n for i in ("0", "7", "10", "70") if i != iid
                                     for n in [i] + [i + suffix for suffix in PUBLISHED])


# ---------------------------------------------------------------- mount.sh, umount.sh

@pytest.mark.parametrize("cwd", [".", "scripts"])
def test_mount_and_umount_use_the_loop_device_of_the_image(install, cwd):
    """Both took the newest entry of /dev/mapper: with images 11 and 12 mounted,
    `umount.sh 11` unmounted image 12."""
    work = {i: install.image(i) for i in ("11", "12", "1")}
    for iid in ("11", "12"):
        res = install.run("mount.sh", iid, cwd=cwd)
        assert res.returncode == 0, res.stdout + res.stderr
    first, second = install.lines("mounts")
    assert first == "/dev/loop1p1 %s/image nodev,nosuid" % work["11"]
    assert second == "/dev/loop2p1 %s/image nodev,nosuid" % work["12"]
    res = install.run("umount.sh", "11", cwd=cwd)
    assert res.returncode == 0, res.stdout + res.stderr
    assert install.lines("mounts") == [second]
    assert install.lines("loops") == ["/dev/loop2 %s/image.raw" % work["12"]]
    # nothing is mounted for image 1: the others stay as they are
    assert install.run("umount.sh", "1", cwd=cwd).returncode == 0
    assert install.lines("mounts") == [second]
    assert install.run("umount.sh", "12", cwd=cwd).returncode == 0
    assert install.lines("mounts") == install.lines("loops") == []


def test_mount_refuses_a_second_mount_of_the_same_image(install):
    install.image("11")
    assert install.run("mount.sh", "11").returncode == 0
    state = install.lines("mounts"), install.lines("loops")
    res = install.run("mount.sh", "11")
    assert res.returncode == 1 and "already mounted" in res.stdout
    assert (install.lines("mounts"), install.lines("loops")) == state


def test_a_failed_mount_leaves_no_loop_device(install):
    install.image("11")
    (install.state / "mount-fails").write_text("")
    assert install.run("mount.sh", "11").returncode == 1
    assert install.lines("mounts") == install.lines("loops") == []


@pytest.mark.parametrize("script", ["mount.sh", "umount.sh"])
@pytest.mark.parametrize("args", [[], ["x"]])
def test_mount_scripts_print_their_usage(install, script, args):
    res = install.run(script, *args)
    assert res.returncode == 1 and "Usage: %s <image ID>" % script in res.stdout
    assert install.lines("calls") == []
