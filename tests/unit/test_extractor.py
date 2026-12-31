"""sources/extractor/extractor.py: what is extracted from an image, and how it ends when something fails."""

import gzip
import importlib.util
import io
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import types

import pytest

pytest.importorskip("magic")
pytest.importorskip("binwalk")
pytest.importorskip("psycopg2")


@pytest.fixture
def ext():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "sources", "extractor", "extractor.py")
    spec = importlib.util.spec_from_file_location("fw_extractor_t", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_item(ext, tmp_path):
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)
    extractor = ext.Extractor(str(fw), None, numproc=False)
    item = ext.ExtractionItem(extractor, str(fw), 0)
    item._check_blacklist = lambda: False
    return item


def test_temp_removed_and_cwd_restored_on_normal_run(ext, tmp_path, monkeypatch):
    item = make_item(ext, tmp_path)
    seen = {}

    def fake(self):
        seen["temp"] = self.temp
        assert os.getcwd() == os.path.realpath(self.temp)
        return False
    monkeypatch.setattr(ext.ExtractionItem, "_extract_in_temp", fake)
    monkeypatch.chdir(tmp_path)
    item.extract()
    assert not os.path.exists(seen["temp"]) and item.temp is None
    assert os.getcwd() == str(tmp_path)


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit, RuntimeError])
def test_temp_removed_on_interrupt_or_error(ext, tmp_path, monkeypatch, exc):
    item = make_item(ext, tmp_path)
    seen = {}

    def fake(self):
        seen["temp"] = self.temp
        raise exc()
    monkeypatch.setattr(ext.ExtractionItem, "_extract_in_temp", fake)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(exc):
        item.extract()
    assert not os.path.exists(seen["temp"])
    assert os.getcwd() == str(tmp_path)


def test_psql_check_failure_reports_and_main_exits_nonzero(ext, monkeypatch, capsys, tmp_path):
    import psycopg2

    def boom(**kw):
        raise psycopg2.OperationalError("no server")
    monkeypatch.setattr(psycopg2, "connect", boom)
    assert ext.psql_check("1.2.3.4") is False
    assert "no server" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["extractor.py", "-sql", "1.2.3.4",
                                      str(tmp_path / "in"), str(tmp_path / "out")])
    assert ext.main() == 1


def test_psql_check_closes_connection(ext, monkeypatch):
    import psycopg2

    class C:
        closed = False

        def close(self):
            C.closed = True
    monkeypatch.setattr(psycopg2, "connect", lambda **kw: C())
    assert ext.psql_check("h") is True and C.closed


# ------------------------------- unprivileged extraction (FIRMAE_EXTRACT_USER, SECURITY.md S9)

def test_binwalk_refuses_root(ext, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(PermissionError):
        ext.binwalk_args()
    monkeypatch.setattr(os, "geteuid", lambda: 999)
    assert ext.binwalk_args() == ["--preserve-symlinks", "-e", "-r"]


@pytest.mark.linux
def test_offline_filter_applies_to_child_process(ext):
    pytest.importorskip("seccomp")
    program = r"""
import runpy, subprocess, sys
f = runpy.run_path(sys.argv[1])
f['restrict_worker_connections']()
child = '''
import errno, socket
for family in (socket.AF_INET, socket.AF_UNIX):
    try:
        socket.socket(family)
    except OSError as e:
        assert e.errno == errno.EPERM
    else:
        raise AssertionError("unexpected socket access")
'''
subprocess.run([sys.executable, '-c', child], check=True)
"""
    subprocess.run([sys.executable, "-c", program, ext.__file__], check=True, timeout=15)


def test_binwalk_scan_gets_binwalk_args(ext, tmp_path, monkeypatch):
    item = make_item(ext, tmp_path)
    item.temp = str(tmp_path)
    seen = {}
    monkeypatch.setattr(ext, "binwalk_args", lambda: ["--marker"])

    def scan(*args, **kw):
        seen["args"] = args
        return []
    monkeypatch.setattr(ext.binwalk, "scan", scan)
    item._extract_in_temp()
    assert seen["args"] == (item.item, "--marker", "-C", str(tmp_path))


def test_disk_full_aborts_extraction(ext, tmp_path, monkeypatch):
    import errno
    item = make_item(ext, tmp_path)
    item.temp = str(tmp_path)
    monkeypatch.setattr(ext, "binwalk_args", lambda: [])

    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr(ext.binwalk, "scan", full)
    with pytest.raises(OSError) as exc:
        item._extract_in_temp()
    assert exc.value.errno == errno.ENOSPC


# ------------------------- quota'd worker workspace (FIRMAE_EXTRACT_TMP_MIB)

GIB = 262144                    # 4 KiB blocks in the default 1024 MiB workspace; also its inode count


def space(bavail=GIB // 2, favail=GIB // 2, blocks=GIB, files=GIB):
    from types import SimpleNamespace
    return SimpleNamespace(f_bsize=4096, f_frsize=4096, f_blocks=blocks, f_bfree=bavail, f_bavail=bavail,
                           f_files=files, f_ffree=favail, f_favail=favail)


HEALTHY = space()


def worker_item(ext, tmp_path, monkeypatch):
    """An item of the unprivileged worker (--image-id) whose scan finds nothing."""
    item = make_item(ext, tmp_path)
    item.temp = str(tmp_path)
    item.extractor.image_id = "12"
    monkeypatch.setattr(ext, "binwalk_args", lambda: [])
    monkeypatch.setattr(ext.binwalk, "scan", lambda *a, **kw: [])
    return item


def assert_quota_error(exc):
    import errno
    assert exc.errno == errno.ENOSPC and "FIRMAE_EXTRACT_TMP_MIB" in str(exc)


@pytest.mark.parametrize("free, full", [
    (HEALTHY, False),
    (space(bavail=GIB // 100 + 1), False),            # 1 % of the blocks left: still usable
    (space(bavail=GIB // 100 - 1), True),             # nearly full, not zero (old check: == 0 only)
    (space(favail=GIB // 100 - 1), True),             # inodes nearly used up
    (space(bavail=255, blocks=3584, files=3584), True),   # 14 MiB quota: below the 1 MiB floor
    (space(bavail=300, blocks=3584, files=3584), False),
    (space(favail=63, blocks=3584, files=3584), True),    # below the 64 inode floor
    (space(bavail=0, favail=0, blocks=0, files=0), False),  # a filesystem without limits
    (space(bavail=256, favail=255, blocks=256, files=256), False),  # empty 1 MiB quota
    (space(bavail=25, favail=25, blocks=256, files=256), False),    # 1 MiB: the minimums are 10 %
    (space(bavail=24, favail=255, blocks=256, files=256), True),    # 1 MiB nearly out of blocks
    (space(bavail=256, favail=24, blocks=256, files=256), True),    # 1 MiB nearly out of inodes
    (space(bavail=3584, favail=3583, blocks=3584, files=3584), False),  # empty 14 MiB quota
    (space(bavail=256, favail=64, blocks=3584, files=3584), False),  # 14 MiB: both minimums met
    (space(bavail=GIB // 100, favail=GIB // 100), False),           # default: still exactly 1 %
])
def test_nearly_full_workspace_stops_the_worker(ext, tmp_path, monkeypatch, free, full):
    item = worker_item(ext, tmp_path, monkeypatch)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: free)
    if not full:
        assert item._extract_in_temp() is False
        return
    with pytest.raises(OSError) as exc:
        item._extract_in_temp()
    assert_quota_error(exc.value)


def test_space_is_checked_before_binwalk_frees_the_carved_input(ext, tmp_path, monkeypatch):
    """An extraction utility fills the quota and fails; binwalk then deletes the
    carved input (-r), so the workspace looks healthy again after the scan."""
    from binwalk.modules.extractor import Extractor as utilities
    item = worker_item(ext, tmp_path, monkeypatch)
    state = {"free": HEALTHY}
    monkeypatch.setattr(ext.os, "statvfs", lambda path: state["free"])

    def unsquashfs(self, cmd, fname, codes=None):
        state["free"] = space(bavail=0)
        return False, cmd
    monkeypatch.setattr(utilities, "execute", unsquashfs)

    def scan(*args, **kw):
        try:
            utilities.execute(None, "unsquashfs", "1A0.squashfs")
        except Exception:
            pass                                      # binwalk keeps it in module.errors
        state["free"] = HEALTHY                       # --rm deleted the carved input
        return []
    monkeypatch.setattr(ext.binwalk, "scan", scan)
    with pytest.raises(OSError) as exc:
        item._extract_in_temp()
    assert_quota_error(exc.value)
    assert utilities.execute is unsquashfs            # binwalk is left as it was


def wrapped_enospc(keep_context=True):
    """What binwalk's Extractor._dd raises when the carved file does not fit;
    without context: only the message is left (e.g. from another process)."""
    import errno
    if not keep_context:
        return Exception("Extractor.dd failed: [Errno 28] %s" % os.strerror(errno.ENOSPC))
    try:
        try:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        except OSError:
            raise Exception("Extractor.dd failed to extract data from 'fw' to '1A0'")
    except Exception as exc:
        return exc


@pytest.mark.parametrize("how", ["raised", "message-only", "module-error"])
def test_wrapped_enospc_is_the_quota_error(ext, tmp_path, monkeypatch, how):
    from types import SimpleNamespace
    item = worker_item(ext, tmp_path, monkeypatch)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: HEALTHY)
    error = wrapped_enospc(keep_context=how != "message-only")
    if how == "module-error":
        module = SimpleNamespace(errors=[SimpleNamespace(exception=error)], results=[],
                                 extractor=SimpleNamespace(directory=None))
        monkeypatch.setattr(ext.binwalk, "scan", lambda *a, **kw: [module])
    else:
        def scan(*a, **kw):
            raise error
        monkeypatch.setattr(ext.binwalk, "scan", scan)
    with pytest.raises(OSError) as exc:
        item._extract_in_temp()
    assert_quota_error(exc.value)


def test_other_errors_are_still_reported_and_skipped(ext, tmp_path, monkeypatch, capsys):
    item = worker_item(ext, tmp_path, monkeypatch)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: HEALTHY)

    def scan(*a, **kw):
        raise Exception("Extractor.dd failed: [Errno 5] Input/output error")
    monkeypatch.setattr(ext.binwalk, "scan", scan)
    assert item._extract_in_temp() is False
    assert "ERROR:" in capsys.readouterr().out


def worker_publisher(ext, tmp_path):
    item = make_item(ext, tmp_path)
    item.extractor.image_id = "12"
    out = tmp_path / "out"
    out.mkdir()
    item.output = str(out / "12")
    return item, out


def test_publish_rechecks_the_workspace_before_writing(ext, tmp_path, monkeypatch):
    item, out = worker_publisher(ext, tmp_path)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: space(favail=10))
    written = []
    with pytest.raises(OSError) as exc:
        item._publish(".tar.gz", written.append)
    assert_quota_error(exc.value)
    assert written == [] and os.listdir(out) == []
    assert not item._output_exists(item.get_rootfs_path())


def test_publish_refuses_an_archive_that_filled_the_workspace(ext, tmp_path, monkeypatch):
    """tarfile ignores short writes: an archive written into a full workspace
    can be truncated without an error."""
    item, out = worker_publisher(ext, tmp_path)
    state = {"free": HEALTHY}
    monkeypatch.setattr(ext.os, "statvfs", lambda path: state["free"])

    def archive(base):
        with open(base + ".tar.gz", "wb") as f:
            f.write(b"\x1f\x8b truncated")
        state["free"] = space(bavail=0)
    with pytest.raises(OSError) as exc:
        item._publish(".tar.gz", archive)
    assert_quota_error(exc.value)
    assert os.listdir(out) == []                      # staging directory removed, nothing published
    state["free"] = HEALTHY
    with pytest.raises(OSError):                      # and nothing later in this run either
        item._publish(".kernel", lambda base: open(base + ".kernel", "wb").close())
    assert os.listdir(out) == []


def test_publish_with_room_left(ext, tmp_path, monkeypatch):
    item, out = worker_publisher(ext, tmp_path)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: HEALTHY)
    item._publish(".kernel", lambda base: open(base + ".kernel", "wb").close())
    assert os.listdir(out) == ["12.kernel"]


def test_main_reports_the_quota_and_fails(ext, tmp_path, monkeypatch, capsys):
    import errno
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)

    class E:
        def __init__(self, *a):
            pass

        def extract(self):
            raise ext.WorkspaceFull(errno.ENOSPC, "full")
    monkeypatch.setattr(ext, "Extractor", E)
    monkeypatch.setattr(ext, "restrict_worker_connections", lambda: None)
    monkeypatch.setattr(ext, "restrict_worker_writes", lambda path: None)
    monkeypatch.setattr(os, "geteuid", lambda: 999)
    monkeypatch.setattr(sys, "argv", ["extractor.py", "--image-id", "12", "-np", "-nf",
                                      str(fw), str(tmp_path / "out")])
    assert ext.main() == 1
    assert "FIRMAE_EXTRACT_TMP_MIB" in capsys.readouterr().err


# ------------------------- memory limit of the worker (FIRMAE_EXTRACT_MEM_MIB)

@pytest.mark.linux
def test_the_memory_limit_holds_for_the_worker_and_its_helpers(ext):
    allocate = "import sys; bytearray(int(sys.argv[1]) << 20)"
    program = """
import runpy, subprocess, sys
runpy.run_path(sys.argv[1])['limit_memory'](100)
extra = 8 * __import__('os').cpu_count()        # stacks of the helpers' threads
bytearray(50 << 20)
subprocess.run([sys.executable, '-c', sys.argv[2], '50'], check=True)
try:
    bytearray(100 + extra + 1 << 20)
except MemoryError:
    pass
else:
    raise SystemExit('no limit')
res = subprocess.run([sys.executable, '-c', sys.argv[2], str(100 + extra + 1)], capture_output=True, text=True)
assert res.returncode == 1 and 'MemoryError' in res.stderr, res
"""
    subprocess.run([sys.executable, "-c", program, ext.__file__, allocate], check=True, timeout=60)


class Scan:
    """binwalk.scan() stand-in: plays a plugin, which hides every exception."""

    def __init__(self, ext, monkeypatch, work=lambda: None, errors=()):
        def scan(*args, **kwargs):
            try:
                work()
            except Exception:
                pass
            return [types.SimpleNamespace(errors=[types.SimpleNamespace(exception=e) for e in errors],
                                          results=[], extractor=types.SimpleNamespace(directory=None))]
        monkeypatch.setattr(ext, "binwalk_args", lambda: [])
        monkeypatch.setattr(ext.binwalk, "scan", scan)


def memory_worker(ext, tmp_path, limit=100 << 20):
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)
    e = ext.Extractor(str(fw), str(tmp_path / "out"), rootfs=True, kernel=False, numproc=False)
    e.image_id = "12"
    e.memory_limit = limit
    return e


@pytest.mark.parametrize("module", ["lzma", "zlib"])
def test_a_plugin_that_runs_out_of_memory_is_noticed(ext, tmp_path, monkeypatch, module):
    def out_of_memory(data):
        raise MemoryError
    module = getattr(ext, module)
    monkeypatch.setattr(module, "decompress", out_of_memory)
    monkeypatch.setattr(ext.ExtractionItem, "_check_blacklist", lambda self: False)
    Scan(ext, monkeypatch, work=lambda: module.decompress(b""))
    with pytest.raises(ext.MemoryLimit):
        memory_worker(ext, tmp_path).extract()
    assert module.decompress is out_of_memory
    memory_worker(ext, tmp_path, limit=None).extract()       # no limit: as before


def test_a_chain_of_exceptions_with_a_loop_ends(ext):
    first, second = ValueError(), KeyError()
    first.__cause__, second.__cause__ = second, first
    assert not ext.is_memory_error(first)


@pytest.mark.parametrize("error, noticed", [(MemoryError(), True), (ValueError(), False)])
def test_a_memory_error_kept_by_binwalk_is_noticed(ext, tmp_path, monkeypatch, error, noticed):
    try:                                      # binwalk re-raises as a plain Exception
        try:
            raise error
        except Exception:
            raise Exception("module failed")
    except Exception as e:
        error = e
    monkeypatch.setattr(ext.ExtractionItem, "_check_blacklist", lambda self: False)
    Scan(ext, monkeypatch, errors=[error])
    e = memory_worker(ext, tmp_path)
    if noticed:
        with pytest.raises(ext.MemoryLimit):
            e.extract()
    else:
        e.extract()


@pytest.mark.parametrize("succeeded, used, own, noticed", [
    (False, 60, 20, True), (False, 40, 20, False), (True, 60, 20, False), (None, 60, 20, True),
    (False, 60, 60, False)])        # we were that large when we started it: it need not have used anything
def test_a_helper_that_runs_out_of_memory_is_noticed(ext, tmp_path, monkeypatch, succeeded, used, own, noticed):
    import resource
    from binwalk.modules.extractor import Extractor as utilities
    monkeypatch.setattr(utilities, "execute", lambda self: (succeeded, "7z"))
    monkeypatch.setattr(resource, "getrusage", lambda who: types.SimpleNamespace(
        ru_maxrss=(own if who == resource.RUSAGE_SELF else used) << 10))
    monkeypatch.setattr(ext, "workspace_full", lambda path: False)
    monkeypatch.setattr(ext.ExtractionItem, "_check_blacklist", lambda self: False)
    Scan(ext, monkeypatch, work=lambda: utilities.execute(None))
    e = memory_worker(ext, tmp_path)
    if noticed:
        with pytest.raises(ext.MemoryLimit):
            e.extract()
    else:
        e.extract()


@pytest.mark.linux
def test_the_size_of_this_process_is_not_a_helpers(repo_root):
    """A child counts as large as its parent was when it was started."""
    program = """if 1:
        import importlib.util, resource, subprocess, sys
        spec = importlib.util.spec_from_file_location("ext", sys.argv[1])
        ext = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ext)
        limit = 64 << 20
        data = b"x" * limit
        del data
        subprocess.run(["false"])
        assert resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024 > limit // 2
        assert not ext.helper_used(limit)
        subprocess.run([sys.executable, "-c", "b'x' * (150 << 20)"])
        assert ext.helper_used(limit)
    """
    # Not started by pytest itself, which may be larger than the helper: the program would count
    # as that large too. The shell in between does, the program it forks does not; without the
    # "exit" the shell could become the program instead of forking.
    subprocess.run(["sh", "-c", '"$@"; exit $?', "sh", sys.executable, "-c", program,
                    str(repo_root / "sources/extractor/extractor.py")], check=True)


def test_a_root_filesystem_found_in_spite_of_the_limit_counts(ext, tmp_path, monkeypatch):
    def out_of_memory(data):
        (tmp_path / "out" / "12.tar.gz").write_bytes(b"")          # by another part of the image
        raise MemoryError
    monkeypatch.setattr(ext.lzma, "decompress", out_of_memory)
    monkeypatch.setattr(ext.ExtractionItem, "_check_blacklist", lambda self: False)
    Scan(ext, monkeypatch, work=lambda: ext.lzma.decompress(b""))
    e = memory_worker(ext, tmp_path)
    real = ext.ExtractionItem._extract_in_temp
    monkeypatch.setattr(ext.ExtractionItem, "_extract_in_temp", lambda self: (real(self), self.update_status()))
    e.extract()
    assert e.out_of_memory and e.rootfs_done


def test_main_reports_the_memory_limit(ext, tmp_path, monkeypatch, capsys):
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)
    limits = []

    class E:
        def __init__(self, *a):
            pass

        def extract(self):
            assert self.memory_limit == 300 << 20
            raise ext.MemoryLimit()
    monkeypatch.setattr(ext, "Extractor", E)
    monkeypatch.setattr(ext, "limit_memory", limits.append)
    monkeypatch.setattr(ext, "restrict_worker_connections", lambda: None)
    monkeypatch.setattr(ext, "restrict_worker_writes", lambda path: None)
    monkeypatch.setattr(os, "geteuid", lambda: 999)
    argv = ["extractor.py", "--image-id", "12", "--memory-mib", "300", "-np", "-nk", str(fw), str(tmp_path / "out")]
    monkeypatch.setattr(sys, "argv", argv)
    assert ext.main() == ext.EXIT_MEMORY == 4 and limits == [300]
    assert "FIRMAE_EXTRACT_MEM_MIB" in capsys.readouterr().err
    for bad in (argv[:1] + argv[3:], argv[:4] + ["0"] + argv[5:]):         # no --image-id; not positive
        monkeypatch.setattr(sys, "argv", bad)
        with pytest.raises(SystemExit) as e:
            ext.main()
        assert e.value.code == 2


@pytest.mark.linux
def test_the_pipeline_knows_the_exit_code_of_the_memory_limit(ext):
    from firmae import extractuser
    assert extractuser.EXIT_MEMORY == ext.EXIT_MEMORY


@pytest.mark.linux
def test_worker_and_helpers_write_only_to_workspace(ext, tmp_path):
    pytest.importorskip("seccomp")
    try:
        abi = ext.landlock_abi()                 # the probe restrict_worker_writes uses
    except OSError as exc:
        pytest.skip("this kernel has no usable Landlock: %s" % exc)
    if abi < 3:
        pytest.skip("this kernel has Landlock ABI %d; the worker needs 3 (truncate)" % abi)
    inside = tmp_path / "workspace"
    inside.mkdir()
    outside = tmp_path / "existing"
    outside.write_bytes(b"original")
    child = """
import errno, os, sys
from pathlib import Path
inside, outside = map(Path, sys.argv[1:])
(inside / 'allowed').write_bytes(b'ok')
for op in (lambda: outside.write_bytes(b'x'), lambda: os.truncate(outside, 1),
           lambda: (outside.parent / 'new').mkdir()):
    try:
        op()
    except PermissionError as exc:
        assert exc.errno == errno.EACCES
    else:
        raise AssertionError('unexpected write access')
"""
    parent = """
import runpy, subprocess, sys
worker = runpy.run_path(sys.argv[1])
worker['restrict_worker_writes'](sys.argv[2])
subprocess.run([sys.executable, '-c', sys.argv[4], *sys.argv[2:4]], check=True)
"""
    subprocess.run(["setpriv", "--no-new-privs", "--", sys.executable, "-c", parent,
                    ext.__file__, str(inside), str(outside), child], check=True, timeout=15)
    assert outside.read_bytes() == b"original"
    assert (inside / "allowed").read_bytes() == b"ok"


def make_tree(root):
    """A small rootfs as the unprivileged extractor leaves it: mode 000 file,
    unreadable directory, setuid file, symlinks, a hard link."""
    for d in ("bin", "etc", "lib", "usr/sbin"):
        os.makedirs(os.path.join(root, d))
    with open(os.path.join(root, "bin", "busybox"), "wb") as f:
        f.write(b"\x7fELF")
    os.chmod(os.path.join(root, "bin", "busybox"), 0o4755)
    os.symlink("busybox", os.path.join(root, "bin", "sh"))
    os.symlink("/var/run", os.path.join(root, "etc", "run"))
    os.link(os.path.join(root, "bin", "busybox"), os.path.join(root, "bin", "ash"))
    with open(os.path.join(root, "etc", "shadow"), "w") as f:
        f.write("root::0:0")
    os.chmod(os.path.join(root, "etc", "shadow"), 0)
    with open(os.path.join(root, "usr", "sbin", "httpd"), "w") as f:
        f.write("x")
    os.chmod(os.path.join(root, "usr", "sbin"), 0)          # unreadable directory


def members(path):
    with tarfile.open(path) as tar:
        return [(m.name, m.type, m.mode, m.linkname, m.size) for m in tar.getmembers()]


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="the unprivileged path")
def test_archive_rootfs_unprivileged_keeps_modes_and_reads_unreadable_entries(ext, tmp_path):
    root = str(tmp_path / "root")
    make_tree(root)
    try:
        check_archive(ext, tmp_path, root)
    finally:                                    # pytest must be able to remove the tree
        os.chmod(os.path.join(root, "usr", "sbin"), 0o755)


def check_archive(ext, tmp_path, root):
    got = ext.archive_rootfs(str(tmp_path / "12"), root)
    assert got == str(tmp_path / "12.tar.gz")
    m = {name: (typ, mode, link, size) for name, typ, mode, link, size in members(got)}
    assert m["./etc/shadow"][1] == 0 and m["./etc/shadow"][3] == 9           # content was read
    assert m["./usr/sbin"][1] == 0 and "./usr/sbin/httpd" in m              # descended into it
    assert m["./bin/busybox"][1] == 0o4755
    assert m["./bin/sh"][0] == tarfile.SYMTYPE and m["./bin/sh"][2] == "busybox"
    assert m["./etc/run"][2] == "/var/run"
    assert {m["./bin/ash"][0], m["./bin/busybox"][0]} == {tarfile.LNKTYPE, tarfile.REGTYPE}
    # same members as shutil.make_archive of the (now readable) tree, modes aside
    ref = shutil.make_archive(str(tmp_path / "ref"), "gztar", root_dir=root)
    strip = lambda ms: [(n, t, l, s) for n, t, _, l, s in ms]
    assert strip(members(got)) == strip(members(ref))


def test_archive_rootfs_as_root_is_make_archive(ext, tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(ext.shutil, "make_archive",
                        lambda base, fmt, root_dir: seen.update(a=(base, fmt, root_dir)) or base + ".tar.gz")
    assert ext.archive_rootfs("/o/12", "/r") == "/o/12.tar.gz"
    assert seen["a"] == ("/o/12", "gztar", "/r")


def test_done_list_counts_as_extracted(ext, tmp_path):
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)
    out = tmp_path / "out"
    out.mkdir()
    e = ext.Extractor(str(fw), str(out), rootfs=True, kernel=False, numproc=False, done=["fw.bin_x.kernel"])
    item = ext.ExtractionItem(e, str(fw), 0)
    assert item.status == (True, False)                     # kernel not wanted; rootfs not done
    e2 = ext.Extractor(str(fw), str(out), rootfs=True, kernel=False, numproc=False,
                       done=[os.path.basename(item.get_rootfs_path())])
    assert ext.ExtractionItem(e2, str(fw), 0).status == (True, True)


def test_main_reads_the_done_list(ext, tmp_path, monkeypatch):
    lst = tmp_path / "done.list"
    lst.write_text("12.tar.gz\n\n12.kernel\n")
    seen = {}

    class E:
        def __init__(self, *a):
            seen["done"] = a[-1]

        def extract(self):
            pass
    monkeypatch.setattr(ext, "Extractor", E)
    monkeypatch.setattr(sys, "argv", ["extractor.py", "-d", "--done-list", str(lst),
                                      str(tmp_path / "in"), str(tmp_path / "out")])
    assert ext.main() == 0
    assert seen["done"] == ["12.tar.gz", "12.kernel"]


@pytest.mark.parametrize("euid, staging, umask", [(999, True, 0), (0, True, None), (999, False, None)])
def test_main_clears_the_umask_only_in_unprivileged_staging(ext, tmp_path, monkeypatch, euid, staging, umask):
    """Measured in phase 2: not as root the umask masked the image's modes (0775 ->
    0755). Cleared only in FIRMAE_EXTRACT_USER's staging mode (--done-list), not
    when a user runs the extractor directly into images/."""
    calls = []
    lst = tmp_path / "done.list"
    lst.write_text("")
    monkeypatch.setattr(os, "geteuid", lambda: euid)
    monkeypatch.setattr(os, "umask", lambda m: calls.append(m) or 0o22)

    class E:
        def __init__(self, *a):
            pass

        def extract(self):
            pass
    monkeypatch.setattr(ext, "Extractor", E)
    extra = ["--done-list", str(lst)] if staging else []
    monkeypatch.setattr(sys, "argv", ["extractor.py", "-d"] + extra + [str(tmp_path / "in"), str(tmp_path / "out")])
    assert ext.main() == (1 if euid == 0 else 0)
    assert calls == ([] if umask is None else [umask])


def test_rootfs_search_stays_in_extracted_directories(ext, tmp_path):
    actual = tmp_path / "real"
    for name in ("bin", "usr", "etc", "lib"):
        (actual / name).mkdir(parents=True)
        (actual / name / "file").touch()
    wrapper = tmp_path / "wrapper"
    wrapper.mkdir()
    (wrapper / "alias").symlink_to(actual, target_is_directory=True)
    assert ext.Extractor.io_find_rootfs(str(wrapper)) == (False, str(wrapper))
    assert ext.Extractor.io_find_rootfs(str(actual)) == (True, str(actual))


def test_magic_handle_closed_when_lookup_fails(ext, tmp_path, monkeypatch):
    events = []
    class Handle:
        def load(self):
            pass

        def file(self, path):
            raise ext.magic.MagicException("lookup failed")

        def close(self):
            events.append("closed")
    monkeypatch.setattr(ext.magic, "open", lambda flags: Handle())
    assert ext.Extractor.magic(str(tmp_path)) is None
    assert events == ["closed"]


def test_interrupted_output_does_not_count_as_finished(ext, tmp_path):
    item = make_item(ext, tmp_path)
    item.output = str(tmp_path / "image")
    def interrupted(base):
        with open(base + ".kernel", "wb") as f:
            f.write(b"partial")
        raise OSError("write failed")
    with pytest.raises(OSError):
        item._publish(".kernel", interrupted)
    assert not item._output_exists(item.get_kernel_path())


def test_batch_skips_output_inside_input_and_links(ext, tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    image = firmware / "image.bin"
    image.touch()
    (firmware / "alias").symlink_to(image)
    out = firmware / "archives"
    out.mkdir()
    (out / "prior.tar.gz").touch()
    extractor = ext.Extractor(str(firmware), str(out), numproc=False)
    seen = []
    extractor._extract_item = seen.append
    extractor.extract()
    assert seen == [str(image)]


# ------------------------------- what is found in an image (the real binwalk)

unprivileged = pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="the extractor refuses to run as root")

KERNEL = b"\0" * 100 + b"Linux version 2.6.36 (root@build) #1 Mon Jan 1 00:00:00 UTC 2018\n" + b"\0" * 200
ROOTFS = {"bin/sh": b"shell", "etc/passwd": b"root::0:0", "lib/libc.so.0": b"libc", "usr/file": b"x"}


def tar(files, links=()):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, str(target)
            t.addfile(info)
    return out.getvalue()


def packed(data):
    """A gzip file. The zeros in front keep deflate from storing the data as it is: binwalk
    would find a signature inside it without unpacking."""
    return gzip.compress(b"\0" * 4096 + data, mtime=0)


def uimage(data, size=None):
    """A Linux kernel for MIPS behind a uImage header that says `size`."""
    return struct.pack(">IIIIIIIBBBB32s", 0x27051956, 0, 0x5f000000, len(data) if size is None else size,
                       0x80000000, 0x80000000, 0, 5, 5, 2, 0, b"kernel") + data


def trx(*parts):
    """A TRX image; its header has the offsets of up to three parts."""
    offsets = [28 + sum(map(len, parts[:i])) if i < len(parts) else 0 for i in range(3)]
    body = b"".join(parts)
    return struct.pack("<4sIIHHIII", b"HDR0", 28 + len(body), 0, 0, 1, *offsets) + body


@pytest.fixture
def extracted(ext, tmp_path, monkeypatch, capsys):
    """extracted(image) -> (kernel, {name: content} of the root filesystem), None for what was not found"""
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(ext.tempfile, "tempdir", str(temp))

    def run(image, name="fw.bin", version_file=None):
        (tmp_path / name).write_bytes(image)
        out = tmp_path / "out"
        extractor = ext.Extractor(str(tmp_path / name), str(out), numproc=False)
        extractor.version_file = version_file
        extractor.extract()
        assert "ERROR" not in capsys.readouterr().out and os.listdir(temp) == []
        found = {"kernel": None, "tar.gz": None}
        for path in out.iterdir():
            tag, suffix = path.name[:len(name) + 33], path.name[len(name) + 34:]
            assert tag == name + "_" + ext.Extractor.io_md5(str(tmp_path / name))
            found[suffix] = path
        rootfs = found["tar.gz"]
        if rootfs:
            with tarfile.open(rootfs) as t:
                rootfs = {m.name[2:]: t.extractfile(m).read() for m in t if m.isfile()}
        return found["kernel"] and found["kernel"].read_bytes(), rootfs
    return run


@unprivileged
def test_the_kernel_of_a_uimage_can_end_with_the_file(extracted):
    assert extracted(uimage(KERNEL)) == (KERNEL, None)


@unprivileged
def test_a_uimage_that_is_longer_than_the_file_is_not_cut_out(extracted):
    """The whole file is the kernel then, as for every other file with the version string."""
    image = uimage(KERNEL, len(KERNEL) + 1)
    assert extracted(image) == (image, None)


@unprivileged
def test_a_uimage_with_the_root_filesystem_behind_it(extracted):
    assert extracted(uimage(KERNEL).ljust(4096, b"\0") + tar(ROOTFS)) == (KERNEL, ROOTFS)


@unprivileged
def test_both_parts_of_a_trx_image_are_found(extracted):
    assert extracted(trx(KERNEL, packed(tar(ROOTFS)))) == (KERNEL, ROOTFS)


@unprivileged
@pytest.mark.characterization
def test_trx_with_a_loader(extracted):
    """The offsets of a TRX header count from its start, but the length of the header is added to
    the one of the third part: the second part gets 28 bytes too many. The root filesystem is
    still found, by unpacking the whole file."""
    rootfs = packed(tar(ROOTFS))
    assert extracted(trx(b"loader" * 10, KERNEL, rootfs)) == (KERNEL + rootfs[:28], ROOTFS)


@unprivileged
def test_a_kernel_without_a_header(extracted, tmp_path):
    assert extracted(KERNEL, version_file=str(tmp_path / "version")) == (KERNEL, None)
    assert (tmp_path / "version").read_text() == "Linux kernel version 2.6.36"


@unprivileged
def test_the_kernel_of_another_system_is_no_kernel(extracted):
    assert extracted(b"\0" * 20 + b"WIND version 2.6\0" + b"\0" * 50) == (None, None)


@unprivileged
def test_an_archive_that_is_no_root_filesystem(extracted):
    assert extracted(tar({"doc/a": b"a", "bin/b": b"b"})) == (None, None)


@unprivileged
@pytest.mark.parametrize("layers, found", [(0, True), (3, True), (4, False)])
def test_archives_are_unpacked_up_to_a_depth(ext, extracted, layers, found):
    assert ext.ExtractionItem.RECURSION_DEPTH == 3
    image = tar(ROOTFS)
    for _ in range(layers):
        image = packed(image)
    assert extracted(image) == (None, ROOTFS if found else None)


@unprivileged
def test_a_link_in_an_archive_does_not_lead_to_a_file_of_the_host(extracted, tmp_path):
    (tmp_path / "host").mkdir()
    (tmp_path / "host" / "vmlinuz").write_bytes(KERNEL)
    links = [("file", tmp_path / "host" / "vmlinuz"), ("sub/folder", tmp_path / "host")]
    assert extracted(tar({"readme": b"text"}, links)) == (None, None)
    assert extracted(tar({"readme": b"text", "vmlinuz": KERNEL}, links)) == (KERNEL, None)


@unprivileged
def test_without_an_output_directory_the_parts_are_only_looked_for(ext, tmp_path, monkeypatch):
    fw = tmp_path / "fw.bin"
    fw.write_bytes(trx(KERNEL, packed(tar(ROOTFS))))
    monkeypatch.chdir(tmp_path)
    extractor = ext.Extractor(str(fw), None, numproc=False)
    extractor.extract()
    assert (extractor.do_kernel, extractor.do_rootfs) == (False, False) and os.listdir(tmp_path) == ["fw.bin"]


# ------------------------------- the parts of it, without binwalk

FILES = {                       # name -> (content, whether binwalk gets it)
    "fw.bin": (KERNEL, True),
    "manual.pdf": (b"%PDF-1.4\n%\xe2\xe3\n" + KERNEL, False),
    "readme": (b"Linux version 2.6.36\n", False),
    "busybox": (b"\x7fELF\1\1\1".ljust(16, b"\0") + struct.pack("<HHI", 2, 8, 1).ljust(36, b"\0"), False),
    "flat": (b"bFLT\0\0\0\4" + b"\0" * 60, False),               # MIME type application/octet-stream
    "libc.so.0": (KERNEL, False), "libc.so": (KERNEL, False), "app.dmg": (KERNEL, False),
    "libc.so.1": (KERNEL, True),
}


@pytest.mark.parametrize("name", FILES)
def test_files_that_are_not_scanned(ext, tmp_path, monkeypatch, name):
    data, scanned = FILES[name]
    calls = []
    monkeypatch.setattr(ext, "binwalk_args", lambda: [])
    monkeypatch.setattr(ext.binwalk, "scan", lambda path, *args, **kwargs: calls.append(path) or [])
    (tmp_path / name).write_bytes(data)
    ext.Extractor(str(tmp_path / name), str(tmp_path / "out"), numproc=False).extract()
    assert calls == ([str(tmp_path / name)] if scanned else [])


UIMAGE = "uImage header, header size: 64 bytes, image size: %d bytes, OS: Linux, image type: %s, compression type: none"
TRX = "TRX firmware header, header size: 28 bytes, loader offset: 0x1C, linux kernel offset: 0x%X, rootfs offset: 0x%X"
LENGTHS = "firmware header, kernel offset: 0x%X, kernel length: 0x%X, rootfs offset: 0x%X, rootfs length: 0x%X"


@pytest.mark.parametrize("offset, desc, parts", [
    (0, UIMAGE % (936, "OS Kernel Image"), [(64, 936)]),
    (100, UIMAGE % (836, "OS Kernel Image"), [(164, 836)]),
    (100, UIMAGE % (837, "OS Kernel Image"), []),
    (0, UIMAGE % (0, "OS Kernel Image"), []),
    (0, UIMAGE % (100, "RAMDisk Image"), []),
    (0, TRX % (400, 0), [(400, 600), (28, 372)]),                   # two parts, their names are swapped
    (100, TRX % (400, 0), [(500, 500), (128, 372)]),
    (0, TRX % (1000, 0), []), (0, TRX % (2000, 0), []),
    (0, TRX % (100, 972), []), (0, TRX % (100, 971), [(100, 899), (999, 1)]),
    (0, LENGTHS % (100, 200, 300, 700), [(100, 200), (300, 700)]),
    (0, LENGTHS % (100, 200, 300, 701), []),
    (0, LENGTHS % (900, 100, 300, 600), [(900, 100), (300, 600)]),
    (0, LENGTHS % (900, 101, 300, 600), []),
    # the numbers of a TP-Link header are decimal in binwalk's description, but read as hexadecimal ones
    pytest.param(0, "TP-Link firmware header, kernel offset: 100, kernel length: 200, rootfs offset: 300, "
                 "rootfs length: 90", [(0x100, 0x200), (0x300, 0x90)], marks=pytest.mark.characterization),
])
def test_the_parts_that_a_header_tells(ext, tmp_path, monkeypatch, offset, desc, parts):
    fw = tmp_path / "fw.bin"
    fw.write_bytes(bytes(i % 251 for i in range(1000)))
    item = ext.ExtractionItem(ext.Extractor(str(fw), str(tmp_path / "out"), numproc=False), str(fw), 0)
    item.temp = str(tmp_path / "temp")
    os.mkdir(item.temp)
    seen = []

    def extract(self):
        with open(self.item, "rb") as f:
            seen.append((f.read(), self.depth, self.tag))
    monkeypatch.setattr(ext.ExtractionItem, "extract", extract)
    module = types.SimpleNamespace(extractor=types.SimpleNamespace(directory=None))
    item._check_firmware(module, types.SimpleNamespace(description=desc, offset=offset))
    assert seen == [(fw.read_bytes()[start:start + size], 0, item.tag) for start, size in parts]


def test_the_file_with_the_original_name_comes_first(ext, tmp_path, monkeypatch):
    item = make_item(ext, tmp_path)
    for name in ("sub/z", "ccc", "bb", "a", "aa"):
        (tmp_path / "x" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "x" / name).write_bytes(name.encode())
    seen = []
    monkeypatch.setattr(ext.ExtractionItem, "extract",
                        lambda self: seen.append((os.path.relpath(self.item, tmp_path / "x"), self.depth, self.tag)))
    module = types.SimpleNamespace(extractor=types.SimpleNamespace(directory=str(tmp_path / "x")))
    for desc, names in (('gzip compressed data, has original file name: "ccc", from Unix', ["ccc", "a", "aa", "bb", "sub/z"]),
                        ("gzip compressed data", ["a", "aa", "bb", "ccc", "sub/z"]),
                        ("Linux kernel version 2.6.36", [])):
        assert item._check_recursive(module, types.SimpleNamespace(description=desc)) is False
        assert seen == [(name, 1, item.tag) for name in names]
        seen.clear()


def test_io_dd_copies_exactly_the_part(ext, tmp_path):
    data = os.urandom((2 << 20) + 100)
    source, target = tmp_path / "source", tmp_path / "target"
    source.write_bytes(data)
    for offset, size in ((0, len(data)), (7, 1 << 20), (99, (1 << 20) + 1), (len(data) - 1, 1)):
        ext.Extractor.io_dd(str(source), offset, size, str(target))
        assert target.read_bytes() == data[offset:offset + size]
    with pytest.raises(EOFError):
        ext.Extractor.io_dd(str(source), 1, len(data), str(target))
    target.unlink()
    ext.Extractor.io_dd(str(source), 0, 0, str(target))
    assert not target.exists()
