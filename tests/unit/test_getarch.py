"""Tests for scripts/getArch.py (REFACTORING_PLAN 2.2, SECURITY.md S3).

Uses the real `file` utility, so it runs on Linux only.
"""

import glob
import io
import os
import struct
import subprocess
import sys
import tarfile
import tempfile

import pytest

from firmae.config import VALID_ARCHS
from scripts import getArch

pytestmark = pytest.mark.linux


def elf(machine, big_endian):
    """Minimal 32-bit ELF executable header that `file` recognises."""
    e = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes([1, 2 if big_endian else 1, 1]) + b"\x00" * 9
    return ident + struct.pack(e + "HHIIIIIHHHHHH", 2, machine, 1, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0)


def elf64(machine, big_endian=False):
    """The same for a 64-bit executable."""
    e = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes([2, 2 if big_endian else 1, 1]) + b"\x00" * 9
    return ident + struct.pack(e + "HHIQQQIHHHHHH", 2, machine, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0)


MIPS, ARM, AARCH64 = 8, 40, 183


def make_tar(path, members):
    """members: list of (name, kind, payload); kind in file/dir/sym/lnk."""
    with tarfile.open(path, "w:gz") as tar:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                tar.addfile(info)
            elif kind == "lnk":
                info.type = tarfile.LNKTYPE
                info.linkname = payload
                tar.addfile(info)
    return str(path)


def last_error(repo_root, tmp_path, script, psycopg2, **env):
    """Run scripts/<script>.py by its path from another directory: the last line on stderr."""
    for d in ("scratch/1", "images", "modules"):
        (tmp_path / d).mkdir(parents=True)
    tar = make_tar(tmp_path / "images/1.tar.gz", [("./bin/busybox", "file", elf(MIPS, False))])
    (tmp_path / "modules/psycopg2.py").write_text(psycopg2)
    args = {"getArch": [tar, "192.0.2.9"], "tar2db": ["-i", "1", "-f", tar, "-h", "192.0.2.9"]}[script]
    res = subprocess.run([sys.executable, str(repo_root / "scripts" / (script + ".py"))] + args, cwd=tmp_path,
                         env={"PATH": os.environ["PATH"], "PYTHONPATH": str(tmp_path / "modules"), **env},
                         capture_output=True, text=True, timeout=60)
    return res.stderr.splitlines()[-1]


@pytest.mark.parametrize("script", ["getArch", "tar2db"])
def test_util_is_found_without_the_script_directory_on_sys_path(repo_root, tmp_path, script):
    """python3 -P and PYTHONSAFEPATH (from Python 3.11 on) leave it out."""
    psycopg2 = "Error = Exception\ndef connect(**kw):\n    raise Exception('CONNECT ' + kw['host'])\n"
    line = last_error(repo_root, tmp_path, script, psycopg2, PYTHONSAFEPATH="1")
    assert line.endswith("Exception: CONNECT 192.0.2.9")


@pytest.mark.parametrize("script", ["getArch", "tar2db"])
def test_a_missing_psycopg2_is_named(repo_root, tmp_path, script):
    missing = "ModuleNotFoundError: No module named 'psycopg2'"
    assert last_error(repo_root, tmp_path, script, "raise " + missing.replace(": ", '("') + '")\n') == missing


@pytest.mark.parametrize("machine,big,expected", [
    (MIPS, True, "mipseb"), (MIPS, False, "mipsel"), (ARM, False, "armel"),
])
def test_detects_architecture(tmp_path, machine, big, expected):
    tar = make_tar(tmp_path / "1.tar.gz", [
        ("./bin", "dir", None),
        ("./bin/busybox", "file", elf(machine, big)),
    ])
    archend, filetype, names = getArch.detect(tar)
    assert archend == expected
    assert "ELF 32-bit" in filetype
    assert names == ["./bin", "./bin/busybox"]


def test_aarch64_is_not_taken_for_32_bit_arm(tmp_path):
    """`file` says "ARM aarch64": found as "ARM", the firmware got a 32-bit
    kernel instead of the message that its architecture is not supported."""
    tar = make_tar(tmp_path / "1.tar.gz", [("./bin/busybox", "file", elf64(AARCH64))])
    archend, filetype, _ = getArch.detect(tar)
    assert "ELF 64-bit LSB" in filetype and "aarch64" in filetype
    assert archend == "arm64el" and archend not in VALID_ARCHS


@pytest.mark.parametrize("order", ["64-bit first", "32-bit first"])
def test_32_bit_programs_decide_when_only_some_are_64_bit(tmp_path, order):
    """A 64-bit kernel with mostly 32-bit programs: those can be emulated."""
    members = [("./bin/bcmtool", "file", elf64(AARCH64)),
               ("./bin/x86tool", "file", elf(3, False)),          # not supported: does not decide either
               ("./bin/readme", "file", b"plain text\n"),
               ("./bin/busybox", "file", elf(ARM, False)),
               ("./usr/sbin/httpd", "file", elf(ARM, False))]
    if order == "32-bit first":
        members.reverse()
    archend, filetype, names = getArch.detect(make_tar(tmp_path / "1.tar.gz", members))
    assert archend == "armel" and "ELF 32-bit" in filetype
    assert names == [m[0] for m in members]


def test_only_64_bit_programs(tmp_path):
    tar = make_tar(tmp_path / "1.tar.gz", [
        ("./bin/busybox", "file", elf64(AARCH64)), ("./bin/sh", "lnk", "./bin/busybox"),
        ("./sbin/x86tool", "file", elf(3, False)), ("./usr/sbin/httpd", "file", elf64(AARCH64)),
        ("./lib/libold.so", "file", elf(ARM, False))])            # no program
    archend, filetype, _ = getArch.detect(tar)
    assert archend == "arm64el" and "aarch64" in filetype


def test_an_unsupported_architecture_still_decides_when_it_is_first(tmp_path):
    tar = make_tar(tmp_path / "1.tar.gz", [("./bin/a", "file", elf(3, False)), ("./bin/b", "file", elf(ARM, False))])
    assert getArch.detect(tar)[0] == "intelel"


def test_hard_links_to_a_checked_program_are_not_read_again(tmp_path, monkeypatch):
    """All candidates are looked at in a 64-bit tree, and an applet of a busybox
    can be a hard link: one `file` run for each, after unpacking from the start."""
    tar = make_tar(tmp_path / "1.tar.gz", [("./bin/busybox", "file", elf64(AARCH64))]
                   + [("./bin/applet%d" % i, "lnk", "./bin/busybox") for i in range(50)]
                   + [("./bin/tool", "lnk", "./lib/tool"), ("./bin/tool2", "lnk", "./lib/tool")])
    read = []
    monkeypatch.setattr(getArch, "file_type_of", lambda t, m, d: read.append(m.name) or "ELF 64-bit LSB, ARM aarch64")
    assert getArch.detect(tar)[0] == "arm64el"
    assert read == ["./bin/busybox", "./bin/tool"]


def test_supported_architectures_are_the_ones_of_the_pipeline():
    assert sorted(getArch.SUPPORTED) == sorted(VALID_ARCHS)


def test_first_candidate_with_architecture_wins_and_others_are_skipped(tmp_path):
    tar = make_tar(tmp_path / "1.tar.gz", [
        ("./etc/passwd", "file", b"root::0:0::/:/bin/sh\n"),       # not a candidate
        ("./bin/sh", "sym", "busybox"),                             # symlink: no data
        ("./bin/readme", "file", b"plain text\n"),                  # no architecture
        ("./bin/busybox", "file", elf(MIPS, False)),
        ("./sbin/init", "file", elf(ARM, False)),
    ])
    assert getArch.detect(tar)[0] == "mipsel"


def test_hard_link_member_is_read_through_its_target(tmp_path):
    tar = make_tar(tmp_path / "1.tar.gz", [
        ("./usr/lib/real", "file", elf(ARM, False)),
        ("./bin/busybox", "lnk", "./usr/lib/real"),
    ])
    assert getArch.detect(tar)[0] == "armel"


def test_no_architecture_found(tmp_path):
    tar = make_tar(tmp_path / "1.tar.gz", [("./bin/script", "file", b"#!/bin/sh\necho\n")])
    assert getArch.detect(tar)[0] is None


def test_path_traversal_member_writes_nothing(tmp_path):
    """SECURITY.md S3: '../' members (which also match the '/bin/' filter) used
    to be extracted by tarfile.extract() relative to /tmp/<IID>."""
    escape_target = tmp_path / "outside" / "bin"
    rel = os.path.relpath(escape_target, tempfile.gettempdir())
    tar = make_tar(tmp_path / "1.tar.gz", [
        ("../../../../../../../../.." + str(escape_target) + "/evil", "file", b"x"),
        (rel + "/evil2", "file", b"x"),
        ("/" + str(escape_target).lstrip("/") + "/evil3", "file", b"x"),
    ])
    before = set(glob.glob(os.path.join(tempfile.gettempdir(), "firmae-arch-*")))
    assert getArch.detect(tar)[0] is None
    assert not (tmp_path / "outside").exists()
    after = set(glob.glob(os.path.join(tempfile.gettempdir(), "firmae-arch-*")))
    assert after == before, "temporary directory was not removed"


def test_member_name_is_not_used_in_file_output(tmp_path):
    """The old code ran `file /tmp/IID/<member>`, so a member path containing
    e.g. 'ARM' or 'MSB' could change the detected architecture."""
    tar = make_tar(tmp_path / "1.tar.gz", [("./bin/ARM_MSB_tool", "file", elf(MIPS, False))])
    archend, filetype, _ = getArch.detect(tar)
    assert archend == "mipsel"
    assert "ARM_MSB_tool" not in filetype


@pytest.mark.parametrize("path,iid", [("./images/12.tar.gz", "12"), ("/x/images/3.tar.gz", "3")])
def test_iid_from_path(path, iid):
    assert getArch.iid_from_path(path) == iid


def test_iid_from_path_rejects_non_numeric():
    with pytest.raises(ValueError):
        getArch.iid_from_path("./images/1;rm -rf.tar.gz")
