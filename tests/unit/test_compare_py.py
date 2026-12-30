"""util/compare.py: no shell, no import-time work, own loop device only."""

import importlib.util
import os
import signal
import socket
import subprocess

import pytest


@pytest.fixture
def cmp_mod(repo_root):
    spec = importlib.util.spec_from_file_location("fw_compare", repo_root / "util" / "compare.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # must not do any work or call os.system
    return mod


def test_no_shell_in_source(repo_root):
    src = (repo_root / "util" / "compare.py").read_text()
    assert "os.system" not in src and "shell=True" not in src
    assert "/dev/loop0" not in src and "/dev/mapper" not in src


def test_helpers(cmp_mod):
    assert cmp_mod.firmware_name("./images/b/12.tar.gz") == "12"
    assert cmp_mod.brand_of("images/netgear/12.tar.gz") == "netgear"
    assert cmp_mod.brand_of("./images/12.tar.gz") == ""
    assert cmp_mod.skip_dir("/dev/x") and cmp_mod.skip_dir("/tmp/dev") and not cmp_mod.skip_dir("/etc")
    assert not cmp_mod.skip_dir("")
    assert cmp_mod.skip_dir("/share/x") and cmp_mod.skip_dir("/share")
    assert not cmp_mod.skip_dir("/shared") and not cmp_mod.skip_dir("/devices/x")


def test_getimage_matches_whole_directory_name(cmp_mod, tmp_path, monkeypatch):
    (tmp_path / "scratch" / "112").mkdir(parents=True)
    (tmp_path / "scratch" / "112" / "image.raw").write_text("x")
    monkeypatch.chdir(tmp_path)
    assert cmp_mod.getimage("12.tar.gz") is None
    assert cmp_mod.getimage("112.tar.gz").endswith("112/image.raw")


EVIL = "a b;$(touch PWNED)`id`'.conf"


def test_copy_does_not_follow_symlinks(cmp_mod, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("host data")
    link = tmp_path / "ln"
    os.symlink(secret, link)
    dst = tmp_path / "out"
    cmp_mod.copy_file(str(link), str(dst))
    assert os.path.islink(dst)
    # an existing symlink at the destination is replaced, not written through
    (tmp_path / "plain").write_text("p")
    cmp_mod.copy_file(str(tmp_path / "plain"), str(dst))
    assert not os.path.islink(dst) and secret.read_text() == "host data"


def test_compare_trees_weird_names_and_outputs(cmp_mod, tmp_path):
    tar = tmp_path / "tar"
    img = tmp_path / "img"
    for d in (tar / "etc", img / "etc", img / "dev", img / "new"):
        d.mkdir(parents=True)
    (tar / "etc" / EVIL).write_text("old\n")
    (img / "etc" / EVIL).write_text("new\n")
    (tar / "etc" / "same").write_text("s")
    (img / "etc" / "same").write_text("s")
    (img / "new" / EVIL).write_text("n")
    (img / "dev" / "skipme").write_text("n")
    os.symlink("/etc/passwd", img / "etc" / "lnk")
    res = tmp_path / "res"
    cmp_mod.compare_trees(str(tar), str(img), str(res))
    assert (res / "etc" / EVIL).read_text() == "new\n"
    assert "old" in (res / "etc" / (EVIL + ".diff")).read_text()
    assert (res / "new" / (EVIL + ".new")).exists()
    assert os.path.islink(res / "etc" / "lnk.new")
    assert not (res / "etc" / "same").exists() and not (res / "dev").exists()
    assert not list(tmp_path.glob("**/PWNED"))


def test_compare_uses_own_loop_device_and_cleans_up(cmp_mod, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "image.raw").write_bytes(b"raw")
    (tmp_path / "t.tar.gz").write_bytes(b"x")
    calls = []

    def fake(argv, **kw):
        assert isinstance(argv, list) and not kw.get("shell")
        calls.append(argv)
        if argv[0] == "losetup" and "--find" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="/dev/loop7\n")
        return subprocess.CompletedProcess(argv, 0, stdout="")
    monkeypatch.setattr(cmp_mod.subprocess, "run", fake)
    monkeypatch.setattr(cmp_mod, "_wait_for_node", lambda p: None)
    seen = {}
    monkeypatch.setattr(cmp_mod, "compare_trees", lambda *a: seen.setdefault("args", a))
    cmp_mod.compare("b", "t.tar.gz", "image.raw")
    names = [c[0] for c in calls]
    assert names == ["tar", "losetup", "mount", "umount", "losetup"]
    tar = calls[0]
    assert "--no-same-owner" in tar and "--no-same-permissions" in tar
    assert calls[1][:4] == ["losetup", "--find", "--show", "--partscan"]
    mount = calls[2]
    assert mount[2].count("nodev") == 1 and "nosuid" in mount[2] and mount[3] == "/dev/loop7p1"
    assert calls[4] == ["losetup", "-d", "/dev/loop7"]
    assert (tmp_path / "work" / "b" / "t" / "image").is_dir()
    assert not list(tmp_path.glob("compare_work_*"))


def test_loop_detached_and_workdir_kept_if_umount_fails(cmp_mod, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "image.raw").write_bytes(b"raw")
    calls = []

    def fake(argv, **kw):
        calls.append(argv)
        if argv[0] == "losetup" and "--find" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="/dev/loop3\n")
        return subprocess.CompletedProcess(argv, 1 if argv[0] == "umount" else 0, stdout="")
    monkeypatch.setattr(cmp_mod.subprocess, "run", fake)
    monkeypatch.setattr(cmp_mod, "_wait_for_node", lambda p: None)
    monkeypatch.setattr(cmp_mod, "compare_trees", lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
    with pytest.raises(RuntimeError):
        cmp_mod.compare("b", "t.tar.gz", "image.raw")
    assert calls[-1] == ["losetup", "-d", "/dev/loop3"]
    assert list(tmp_path.glob("compare_work_*"))      # still mounted: never rmtree it


@pytest.fixture
def trees(tmp_path):
    """(tar, img, res, host): both firmware trees with /etc, the results, a directory of the host"""
    tar, img, res, host = (tmp_path / n for n in ("tar", "img", "res", "host"))
    for d in (tar / "etc", img / "etc", host):
        d.mkdir(parents=True)
    (host / "file").write_text("host data")
    return tar, img, res, host


def test_diff_is_not_written_through_a_link_of_the_firmware(cmp_mod, trees):
    tar, img, res, host = trees
    (tar / "etc/x").write_text("old\n")
    (img / "etc/x").write_text("new\n")
    os.symlink("elsewhere", tar / "etc/x.diff")
    os.symlink(host / "file", img / "etc/x.diff")
    # twice: the order of the files in a directory is not defined, and the second
    # run finds the outputs of the first one
    for _ in range(2):
        cmp_mod.compare_trees(str(tar), str(img), str(res))
    assert (host / "file").read_text() == "host data"
    assert (res / "etc/x").read_text() == "new\n"


def test_a_link_in_the_results_is_no_directory(cmp_mod, trees):
    tar, img, res, host = trees
    (img / "etc/sub").mkdir()
    (img / "etc/sub/x").write_text("x")
    (res / "etc").mkdir(parents=True)
    os.symlink(host, res / "etc/sub")
    cmp_mod.compare_trees(str(tar), str(img), str(res))
    assert os.listdir(host) == ["file"]
    assert (res / "etc/sub/x.new").read_text() == "x" and not os.path.islink(res / "etc/sub")


def test_a_linked_directory_of_the_other_tree_is_not_followed(cmp_mod, trees):
    tar, img, res, host = trees
    (tar / "etc").rmdir()
    os.symlink(host, tar / "etc")
    (img / "etc/file").write_text("firmware")
    cmp_mod.compare_trees(str(tar), str(img), str(res))
    assert os.listdir(res / "etc") == ["file.new"]
    assert (res / "etc/file.new").read_text() == "firmware"


def test_copies_have_no_special_modes(cmp_mod, trees):
    tar, img, res, _ = trees
    (img / "etc/su").write_text("x")
    (img / "etc/su").chmod(0o4755)
    cmp_mod.compare_trees(str(tar), str(img), str(res))
    assert os.stat(res / "etc/su.new").st_mode & 0o7111 == 0


def test_deleted_files_and_shared_are_reported(cmp_mod, trees):
    tar, img, res, _ = trees
    for d in ("shared", "share", "gone"):
        (tar / d).mkdir()
        (tar / d / "x").write_text(d)
    (tar / "etc/kept").write_text("k")
    (img / "etc/kept").write_text("k")
    cmp_mod.compare_trees(str(tar), str(img), str(res))
    assert sorted(str(p.relative_to(res)) for p in res.rglob("*") if p.is_file()) == ["gone/x.deleted", "shared/x.deleted"]


def test_an_output_with_the_name_of_a_directory_does_not_stop_the_rest(cmp_mod, trees, capsys):
    tar, img, res, _ = trees
    (img / "etc/a.new").mkdir()
    for n in ("etc/a.new/in", "etc/a", "etc/b", "etc/" + "n" * 253):
        (img / n).write_text("x")
    for _ in range(2):                                      # the second time the directory exists
        cmp_mod.compare_trees(str(tar), str(img), str(res))
    assert (res / "etc/a.new/in.new").exists() and (res / "etc/b.new").exists()
    err = capsys.readouterr().err
    assert "'/etc/a.new' was not saved" in err and "nnn.new' was not saved" in err


@pytest.fixture
def no_block():
    """Opening a FIFO waits for ever: fail instead."""
    def late(signum, frame):
        raise AssertionError("blocked")
    previous = signal.signal(signal.SIGALRM, late)
    signal.alarm(2)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


@pytest.mark.parametrize("kind", ["fifo", "socket"])
def test_special_files_are_skipped(cmp_mod, tmp_path, monkeypatch, no_block, kind):
    monkeypatch.chdir(tmp_path)

    def special(folder):
        os.makedirs(folder, exist_ok=True)
        path = os.path.relpath(os.path.join(folder, "a_preinit"))
        if kind == "fifo":
            os.mkfifo(path)
        else:
            with socket.socket(socket.AF_UNIX) as s:
                s.bind(path)
        with open(os.path.join(folder, "c_preinit"), "w") as f:
            f.write("x")
        os.symlink("/dev/zero", os.path.join(folder, "d_preinit"))

    special("scratch/7")
    cmp_mod.compareconf("b", "7.tar.gz", "scratch/7/image.raw")
    monkeypatch.setattr(cmp_mod, "extract_tar", lambda tarfile, dest: special(dest + "/etc"))
    cmp_mod.checkExist("b", "7.tar.gz", "scratch/7/image.raw")
    for folder in ("work/b/7", "work/b/7/etc"):
        assert sorted(n for n in os.listdir(folder) if n != "etc") == ["c_preinit", "d_preinit"]
        assert os.readlink(folder + "/d_preinit") == "/dev/zero"
