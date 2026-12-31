"""An image id says nothing about the firmware: a recreated or another database
gives the same number to another one. scratch/<IID>/firmware.md5 and
images/<IID>.md5 record whose files these are (firmae/pipeline.py). Those of another
firmware are set aside, never deleted: they may be the results of weeks."""

import hashlib
import os
import shutil
import signal
import tarfile

import pytest

from firmae import pipeline
from firmae.errors import ExitCode
from scripts import makeNetwork as mn

from test_pipeline import IID, _tiny_tgz, as_user, built, fw, project, run  # noqa: F401  (fixtures)

pytestmark = pytest.mark.linux

ASIDE = "not from this firmware"


def md5(path):
    with open(path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()


def owners(project):
    return [p.read_text().strip() if p.exists() else None
            for p in (project / "scratch" / IID / "firmware.md5", project / "images" / (IID + ".md5"))]


def aside(project, where="scratch"):
    """What scratch/ or images/ holds under the new name."""
    return sorted((project / where).glob(IID + ".replaced-*"))


def tar_of(name):
    return _tiny_tgz([("./" + name, tarfile.DIRTYPE)])


def results(work):
    (work / "analysis_log").mkdir()
    (work / "analysis_log" / "result").write_text("weeks of work")


def rebuilt(project):
    """Whether makeImage.sh ran since the last call."""
    done = project / "image_done"
    ran = done.exists()
    if ran:
        done.unlink()
    return ran


@pytest.mark.parametrize("option", ["check", "run"])
def test_another_firmware_with_the_same_id_gets_its_own_files(project, as_user, option):
    (project / "scripts/run_mode.sh").write_text("")
    old, new = fw(project, "old.zip"), fw(project, "new.zip")
    as_user.behaviour["tar"] = tar_of("old")
    code, _, work = run(project, firmware=old)
    assert code == ExitCode.OK and rebuilt(project) and owners(project) == [md5(old)] * 2
    results(work)
    os.symlink("/etc", work / "link")
    (work / "image.raw").write_text("disk")
    (work / (IID + ".tar.gz")).write_text("copy")
    tarball = project / "images" / (IID + ".tar.gz")
    first = tarball.read_bytes()
    log = (work / "firmae.log").read_text()
    lock = (work / ".firmae.lock").stat().st_ino

    as_user.behaviour["tar"] = tar_of("new")
    code, out, _ = run(project, option=option, firmware=new)
    assert code == ExitCode.OK, out
    assert out.count(ASIDE) == 1 and rebuilt(project)
    assert tarball.read_bytes() != first
    assert owners(project) == [md5(new)] * 2 and (work / "name").read_text() == "new\n"
    assert not (work / "analysis_log").exists() and not os.path.lexists(work / "link")
    assert (work / ".firmae.lock").stat().st_ino == lock
    # the old ones are complete under the name that was printed
    kept, = aside(project)
    assert ("scratch/%s and images/%s.*: " % (IID, IID)) in out
    assert ("set aside as scratch/%s and images/%s.* (without the disk image image.raw: it is built again "
            "from the tarball when it is needed), " % (kept.name, kept.name)) in out
    assert (kept / "analysis_log" / "result").read_text() == "weeks of work"
    assert (kept / "firmae.log").read_text() == log and (kept / "name").read_text() == "old\n"
    assert os.readlink(kept / "link") == "/etc" and (kept / "firmware.md5").read_text().strip() == md5(old)
    assert (project / "images" / (kept.name + ".tar.gz")).read_bytes() == first
    assert (project / "images" / (kept.name + ".md5")).read_text().strip() == md5(old)
    # but for what is made from the tarball
    assert not (kept / "image.raw").exists() and not (kept / (IID + ".tar.gz")).exists()
    # and from now on they are its own
    code, out, _ = run(project, firmware=new)
    assert code == ExitCode.OK and ASIDE not in out and not rebuilt(project) and aside(project) == [kept]


def test_nothing_that_was_set_aside_is_overwritten(project, as_user, monkeypatch):
    monkeypatch.setattr(pipeline.time, "strftime", lambda *a: "20261226-120000")
    for n, name in enumerate(("a", "b", "c", "d")):
        code, out, work = run(project, firmware=fw(project, name + ".zip"))
        assert code == ExitCode.OK, out
        (work / "mine").write_text(name)
    stamp = IID + ".replaced-20261226-120000"
    assert {p.name: (p / "mine").read_text() for p in aside(project)} == {stamp: "a", stamp + "-2": "b", stamp + "-3": "c"}
    assert len(aside(project, "images")) == 3 * 3              # tarball, kernel, mark


@pytest.mark.parametrize("missing", ["images", "images mark"])
def test_the_disk_image_is_kept_when_it_cannot_be_made_again(project, as_user, missing):
    code, _, work = run(project, firmware=fw(project, "old.zip"))
    (work / "image.raw").write_text("disk")
    if missing == "images":
        shutil.rmtree(project / "images")
    else:
        (project / "images" / (IID + ".md5")).unlink()       # is that tarball the one it was made from?
    assert run(project, firmware=fw(project, "new.zip"))[0] == ExitCode.OK
    assert (aside(project)[0] / "image.raw").read_text() == "disk"


def test_files_that_are_moved_back_work_again(project, as_user):
    (project / "scripts/run_mode.sh").write_text('cp "scratch/$2/image.raw" "$PROJECT/disk"\n')
    old, new = fw(project, "old.zip"), fw(project, "new.zip")
    code, _, work = run(project, firmware=old)
    results(work)
    (work / "run.sh").write_text(mn.runShWrapper(int(IID)))
    (work / mn.EMULATION_FILE).write_text("FORMAT=1\n")
    assert code == ExitCode.OK and run(project, firmware=new)[0] == ExitCode.OK
    kept, = aside(project)
    shutil.rmtree(work)
    os.rename(kept, work)
    for path in aside(project, "images"):
        os.replace(path, str(path).replace(kept.name, IID))
    rebuilt(project)
    code, out, _ = run(project, option="run", firmware=old)
    assert code == ExitCode.OK and ASIDE not in out and rebuilt(project)
    assert (project / "disk").exists() and (work / "analysis_log" / "result").exists()


@pytest.mark.parametrize("fails", ["mkdir", "fsync 1", "fsync 2"])
@pytest.mark.parametrize("error", [OSError(28, "No space left on device"), KeyboardInterrupt()])
def test_nothing_changes_when_the_new_directory_cannot_be_made(project, as_user, monkeypatch, fails, error):
    """The files were nobody's from then on: their own firmware's next run set them aside."""
    old, new = fw(project, "old.zip"), fw(project, "new.zip")
    code, _, work = run(project, firmware=old)
    assert code == ExitCode.OK
    results(work)
    rebuilt(project)
    before = sorted(os.listdir(work))
    name, _, at = fails.partition(" ")
    real, count = getattr(os, name), [0]

    def call(*a, **kw):
        if name == "fsync" or "dir_fd" in kw:
            count[0] += 1
            if count[0] == int(at or 1):
                raise error
        return real(*a, **kw)
    with monkeypatch.context() as m:
        m.setattr(pipeline.os, name, call)
        if isinstance(error, OSError):
            code, out, _ = run(project, firmware=new)
            assert code == ExitCode.INTERNAL and "No space left on device" in out and ASIDE not in out
        else:
            with pytest.raises(KeyboardInterrupt):
                run(project, firmware=new)
    assert count[0] and owners(project) == [md5(old)] * 2
    assert sorted(os.listdir(work)) == before and not aside(project) and not aside(project, "images")
    code, out, _ = run(project, firmware=old)
    assert code == ExitCode.OK and ASIDE not in out and not rebuilt(project)


def test_a_signal_waits_until_all_of_it_is_set_aside(project, as_user, monkeypatch):
    old, new = fw(project, "old.zip"), fw(project, "new.zip")
    code, _, work = run(project, firmware=old)
    results(work)
    real = os.rename
    sent = []

    def rename(*a, **kw):
        if not sent:
            sent.append(os.kill(os.getpid(), signal.SIGINT))
        return real(*a, **kw)
    with monkeypatch.context() as m:
        m.setattr(pipeline.os, "rename", rename)
        with pytest.raises(KeyboardInterrupt):
            run(project, firmware=new)
    assert sorted(os.listdir(work)) == [".firmae.lock", "firmware.md5"]
    kept, = aside(project)
    assert (kept / "analysis_log" / "result").exists() and (kept / "firmware.md5").read_text().strip() == md5(old)
    assert len(aside(project, "images")) == 3
    code, out, _ = run(project, firmware=old)
    assert code == ExitCode.OK and aside(project) == [kept]


def test_the_extractor_without_a_worker_runs_again(project):
    """It writes images/<IID>.tar.gz before the id is known, or skips it because it is there."""
    script = project / "sources/extractor/extractor.py"
    script.write_text(script.read_text() + '[ -s images/%s.tar.gz ] || echo "${@: -2:1}" > images/%s.tar.gz\n' % (IID, IID))
    assert run(project, firmware=fw(project, "old.zip"))[0] == ExitCode.OK and rebuilt(project)
    code, out, _ = run(project, firmware=fw(project, "new.zip"))
    assert code == ExitCode.OK and ASIDE in out and rebuilt(project)
    assert (project / "images" / (IID + ".tar.gz")).read_text().endswith("new.zip\n")


@pytest.mark.parametrize("gone", ["scratch", "images", "scratch mark", "images mark"])
def test_one_mark_is_enough(project, as_user, gone):
    """scratch/<IID> or images/ is often removed by hand; what is left still says whose it is."""
    old = fw(project, "old.zip")
    assert run(project, firmware=old)[0] == ExitCode.OK
    saved = project.parent / "saved"
    shutil.copytree(project, saved, symlinks=True)
    for firmware, foreign in ((old, False), (fw(project, "new.zip"), True)):
        shutil.rmtree(project)
        shutil.copytree(saved, project, symlinks=True)
        if gone in ("scratch", "images"):
            shutil.rmtree(project / gone)
        else:
            (project / "scratch" / IID / "firmware.md5" if gone == "scratch mark"
             else project / "images" / (IID + ".md5")).unlink()
        code, out, _ = run(project, firmware=firmware)
        assert code == ExitCode.OK and (ASIDE in out) == foreign, out
        assert owners(project) == [md5(firmware)] * 2


def unmarked(project, name):
    """scratch/<IID> and images/<IID>.* of a version that did not record the owner."""
    work = project / "scratch" / IID
    built(work)
    results(work)
    if name is not None:
        (work / "name").write_text(name + "\n")
    (project / "images").mkdir()
    (project / "images" / (IID + ".tar.gz")).write_bytes(_tiny_tgz())
    return work


@pytest.mark.parametrize("name, first, extracted, kept", [
    ("DIR-868L", None, True, True),
    (None, None, True, True),
    ("other", None, True, False),        # the database knows the id, but the files have another name
    ("other", "another.zip", True, False),
    ("other", "other.zip", True, True),  # the file has been renamed since it was registered
    ("DIR-868L", "DIR-868L.zip", False, False)])  # it has never seen this image being extracted: a new one
def test_an_installation_without_marks(project, as_user, name, first, extracted, kept):
    """It is kept if nothing speaks against it."""
    work = unmarked(project, name)
    as_user.extracted.return_value = extracted
    as_user.filename.return_value = first
    code, out, _ = run(project)
    assert code == ExitCode.OK, out
    assert (ASIDE not in out) == kept and rebuilt(project) == (not kept)
    assert owners(project) == [md5(fw(project))] * 2
    where = work if kept else aside(project)[0]
    assert (where / "analysis_log" / "result").read_text() == "weeks of work"


@pytest.mark.parametrize("file, recorded", [("DIR\u00a0868L.zip", "DIR\u00a0868L"), ("DIR\u00a0868L.zip", "DIR?868L"),
                                            ("a\u00a0.zip", "a"), ("a\tb.zip", "a\tb"), (" a .zip", "a")])
def test_a_name_that_another_version_wrote_differently(project, as_user, file, recorded):
    unmarked(project, recorded)
    code, out, _ = run(project, firmware=fw(project, file))
    assert code == ExitCode.OK and ASIDE not in out and not rebuilt(project)


def test_a_renamed_file_without_a_worker(project, as_user, monkeypatch):
    monkeypatch.delenv("FIRMAE_EXTRACT_USER")
    unmarked(project, "old name")
    as_user.filename.return_value = "old name.bin"
    code, out, _ = run(project)
    assert code == ExitCode.OK and ASIDE not in out and not rebuilt(project)


@pytest.mark.parametrize("damaged", [b"", b"\n", b"0123456789abcdef", b"\xff" * 32, b"x" * 100, "directory", "link"])
@pytest.mark.parametrize("marks", ["scratch", "images", "both"])
def test_a_damaged_mark_is_no_mark(project, as_user, damaged, marks):
    """After a crash or on a full disk: it says nothing about another firmware."""
    old = fw(project)
    code, _, work = run(project, firmware=old)
    results(work)
    rebuilt(project)
    for place, path in (("scratch", work / "firmware.md5"), ("images", project / "images" / (IID + ".md5"))):
        if marks in (place, "both"):
            path.unlink()
            if damaged == "directory":
                path.mkdir()
                (path / "x").write_text("")
            elif damaged == "link":
                path.symlink_to("/etc/hostname")
            else:
                path.write_bytes(damaged)
    code, out, _ = run(project, firmware=old)
    assert code == ExitCode.OK and ASIDE not in out and not rebuilt(project)
    assert (work / "analysis_log" / "result").exists() and owners(project) == [md5(old)] * 2


def test_an_unfinished_first_run_is_not_another_firmware(project, as_user):
    """Nothing but notes in scratch/<IID>: nothing to remove, and no question to the database."""
    work = project / "scratch" / IID
    work.mkdir(parents=True)
    (work / "result").write_text("extraction fail\n")
    as_user.extracted.side_effect = AssertionError("must not be called")
    code, out, _ = run(project)
    assert code == ExitCode.OK and ASIDE not in out


class Killed(BaseException):
    pass


def test_a_run_killed_at_any_step(project, as_user, monkeypatch):
    """kill -9 before each of the file operations: the next run, of either firmware, has
    files of its own, and the results are still there."""
    old, new = fw(project, "old.zip"), fw(project, "new.zip")
    as_user.behaviour["tar"] = tar_of("old")
    code, _, work = run(project, firmware=old)
    assert code == ExitCode.OK
    results(work)
    for path in list(work.glob("time_*")) + list(work.glob("*.log")):       # fewer steps
        path.unlink()
    monkeypatch.setattr(pipeline.Pipeline, "_bash_fn", lambda *a: 0)         # and quick ones
    saved = project.parent / "saved"
    shutil.copytree(project, saved, symlinks=True)

    def restore(source):
        shutil.rmtree(project)
        shutil.copytree(source, project, symlinks=True)
    step, reached = 0, True
    while reached:
        step, reached = step + 1, False
        restore(saved)
        count, inside = [0], [0]

        def wrap(real):
            def call(*a, **kw):
                if inside[0] and any(k.endswith("dir_fd") for k in kw):
                    count[0] += 1
                    if count[0] >= step:                # also its cleanup does not run
                        raise Killed()
                return real(*a, **kw)
            return call

        def watch(real):                                # not the operations of the extraction
            def call(*a, **kw):
                inside[0] += 1
                try:
                    return real(*a, **kw)
                finally:
                    inside[0] -= 1
            return call
        with monkeypatch.context() as m:
            for name in ("unlink", "replace", "rename", "mkdir", "rmdir"):
                m.setattr(pipeline.os, name, wrap(getattr(os, name)))
            m.setattr(pipeline.Pipeline, "_claim_image", watch(pipeline.Pipeline._claim_image))
            m.setattr(pipeline.Pipeline, "_mark_images", watch(pipeline.Pipeline._mark_images))
            try:
                as_user.behaviour["tar"] = tar_of("new")
                run(project, firmware=new)
            except Killed:
                reached = True
        killed = project.parent / "killed"
        shutil.copytree(project, killed, symlinks=True)
        for firmware, name in ((new, "new"), (old, "old")):
            restore(killed)
            as_user.behaviour["tar"] = tar_of(name)
            code, out, _ = run(project, firmware=firmware)
            assert code == ExitCode.OK, (step, name, out)
            assert owners(project) == [md5(firmware)] * 2 and (work / "name").read_text() == name + "\n"
            with tarfile.open(project / "images" / (IID + ".tar.gz")) as tar:
                assert {"./old", "./new"} & set(tar.getnames()) == {"./" + name}, (step, name)
            found = [p.read_text() for p in (project / "scratch").glob("*/analysis_log/result")]
            assert found == ["weeks of work"], (step, name)
        shutil.rmtree(killed)
    assert step > 10


def mounted(project, monkeypatch, point):
    """/proc/self/mountinfo has a mount at `point`."""
    table = project / "mountinfo"
    table.write_text("36 25 7:1 / %s rw - ext2 /dev/loop1 rw\n" % str(point).replace("t", "\\164"))
    monkeypatch.setattr(pipeline, "open", lambda path, *a, **kw: open(
        table if path == "/proc/self/mountinfo" else path, *a, **kw), raising=False)


@pytest.mark.parametrize("what, said", [("mount", "image is mounted"), ("qemu", "its QEMU is running"),
                                        ("loop", "image.raw has a loop device")])
def test_files_in_use_are_not_removed(project, as_user, monkeypatch, what, said):
    assert run(project, firmware=fw(project, "old.zip"))[0] == ExitCode.OK
    work = project / "scratch" / IID
    (work / "image.raw").write_text("disk")
    before = sorted(os.listdir(work))
    if what == "mount":
        mounted(project, monkeypatch, work / "image")
    elif what == "qemu":
        monkeypatch.setattr(pipeline.procutil, "qemu_pids", lambda *a: ["4242"])
    else:
        tools = project / "tools"
        tools.mkdir()
        (tools / "losetup").write_text('#!/bin/bash\n[ "$1" != -j ] || echo "/dev/loop9: []: ($2)"\n')
        (tools / "losetup").chmod(0o755)
        monkeypatch.setenv("PATH", "%s:%s" % (tools, os.environ["PATH"]))
    code, out, _ = run(project, firmware=fw(project, "new.zip"))
    assert code == ExitCode.INTERNAL and said in out and not aside(project)
    assert sorted(os.listdir(work)) == before and (project / "images" / (IID + ".tar.gz")).exists()


def test_a_mount_of_an_image_whose_id_only_begins_the_same_is_not_ours(project, as_user, monkeypatch):
    """scratch/10 is not in scratch/1."""
    assert run(project, firmware=fw(project, "old.zip"))[0] == ExitCode.OK
    mounted(project, monkeypatch, project / "scratch" / (IID + "0") / "image")
    code, out, _ = run(project, firmware=fw(project, "new.zip"))
    assert code == ExitCode.OK, out
    assert len(aside(project)) == 1


def test_the_owner_is_settled_under_the_image_lock_and_before_the_worker(project, as_user, monkeypatch):
    """The old tarball must be gone when the worker is told what exists already."""
    assert run(project, firmware=fw(project, "old.zip"))[0] == ExitCode.OK
    del as_user.calls[:]
    held = []
    real = pipeline.Pipeline._set_aside

    def set_aside(self, *args):
        held.append(self._lock_fd is not None and self._fw_lock_fd is not None)
        real(self, *args)
    monkeypatch.setattr(pipeline.Pipeline, "_set_aside", set_aside)
    assert run(project, firmware=fw(project, "new.zip"))[0] == ExitCode.OK
    assert held == [True] and [c["done"] for c in as_user.calls] == [[], []]


def test_a_firmware_that_changes_while_it_is_read(project, as_user):
    """The staged copy got another id than the one whose lock is held."""
    as_user.register.side_effect = [IID, "987655"]
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION and "changed meanwhile" in out
    assert as_user.calls == [] and not (project / "images").exists()


@pytest.mark.parametrize("worker", [True, False])
def test_a_firmware_that_is_replaced_while_the_run_waits_for_a_slot(project, as_user, monkeypatch, worker):
    """The lock and the mark are for the old content, the image id was the one of the
    new: that image got a wrong mark, and its files were taken for another firmware's."""
    if not worker:
        monkeypatch.delenv("FIRMAE_EXTRACT_USER")
    new = fw(project, "new.zip")
    code, _, work = run(project, firmware=new)
    assert code == ExitCode.OK
    results(work)
    before = owners(project)
    path = fw(project, "router.zip")

    def register(path, brand, ip, digest=None):              # as util.py does it
        if digest not in (None, md5(path)):
            raise ValueError("the firmware file changed meanwhile")
        return IID
    as_user.register.side_effect = register
    monkeypatch.setattr(pipeline.Pipeline, "_acquire_slot", lambda self: shutil.copy(new, path))
    code, out, _ = run(project, firmware=path)
    assert code == ExitCode.EXTRACTION and "router.zip" in out and "changed meanwhile" in out
    assert ASIDE not in out and owners(project) == before and (work / "analysis_log" / "result").exists()


@pytest.mark.parametrize("when", ["before", "after"])
def test_a_link_in_the_place_of_the_directory_is_not_followed(project, as_user, monkeypatch, when):
    """A container can write in scratch/: neither before we open scratch/<IID> nor later
    may a link there lead us to other files."""
    code, _, work = run(project, firmware=fw(project, "old.zip"))
    results(work)
    victim = project.parent / "victim"
    (victim / "Documents").mkdir(parents=True)
    (victim / "Documents" / "thesis").write_text("x")
    (victim / "firmware.md5").write_text("0" * 32 + "\n")
    moved = project / "scratch" / "moved"

    def swap():
        if not moved.exists():
            os.rename(work, moved)
            os.symlink(victim, work)
    name = "_bash_fn" if when == "before" else "_still_used"
    real = getattr(pipeline.Pipeline, name)

    def swapped(self, *args):
        result = real(self, *args)
        if args[0] == "release_emulation" or when == "after":
            swap()
        return result
    monkeypatch.setattr(pipeline.Pipeline, name, swapped)
    content = sorted(str(p) for p in victim.rglob("*"))
    if when == "after":              # only the hand-over: the stages after it are not the subject
        monkeypatch.setattr(pipeline.Pipeline, "_extract", lambda *a: 1 / 0)
    code, out, _ = run(project, firmware=fw(project, "new.zip"))
    assert code == ExitCode.INTERNAL and moved.exists()
    assert sorted(str(p) for p in victim.rglob("*")) == content
    assert (victim / "firmware.md5").read_text() == "0" * 32 + "\n"
    if when == "before":
        assert "cannot take over the old files" in out and (moved / "analysis_log" / "result").exists()
    else:
        assert (aside(project)[0] / "analysis_log" / "result").exists() and not (moved / "analysis_log").exists()


def test_scratch_on_another_disk(project, as_user):
    """scratch/ may be a link; only scratch/<IID> must not be one."""
    (project.parent / "disk").mkdir()
    os.symlink(project.parent / "disk", project / "scratch")
    for name in ("old.zip", "new.zip"):
        code, out, _ = run(project, firmware=fw(project, name))
        assert code == ExitCode.OK, out
    assert len(aside(project)) == 1
