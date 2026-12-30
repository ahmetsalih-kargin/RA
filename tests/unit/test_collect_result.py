"""util/collect_result.py writes one line per image of scratch/ into result.txt."""

import subprocess
import sys


def test_lock_directories_and_other_encodings(repo_root, tmp_path):
    (tmp_path / "firmae.config").write_text("")
    for name in (".locks", ".slots", "12", "3"):
        (tmp_path / "scratch" / name).mkdir(parents=True)
    image = tmp_path / "scratch" / "3"
    (image / "brand").write_text("dlink\n")
    (image / "name").write_bytes(b"caf\xe9.zip\n")
    (image / "analysis_log").mkdir()
    (image / "analysis_log" / "rsf").write_bytes(b"\xff\xfe b33f_2 vulnerable\n")
    (image / "qemu.final.serial.log").write_bytes(b"\xff [ANALYZE] sh: echo b33f_1\n")
    res = subprocess.run([sys.executable, str(repo_root / "util" / "collect_result.py")], cwd=tmp_path,
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    lines = [l.split("XXXX") for l in (tmp_path / "result.txt").read_text(encoding="utf-8").splitlines()]
    assert lines[1:] == [["3", "dlink", "caf\ufffd.zip", "None", "None", "None", "None", "b33f_1,b33f_2"],
                         ["12"] + ["None"] * 7]
