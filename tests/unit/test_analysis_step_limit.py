"""analyses/analyses_all.sh ends a step after FIRMAE_TIMEOUT_ANALYSIS_STEP seconds.
The steps are stubs; the PID namespace of run_mode.sh is a real one in a user
namespace (no root needed)."""

import os
import shutil
import subprocess

import pytest

from firmae import pipeline

pytestmark = pytest.mark.linux

UNSHARE = ["/usr/bin/unshare", "--user", "--map-root-user", "--pid", "--fork", "--mount-proc"]
# Outside of a PID namespace `kill -1` would end every process of the user: it is
# only written down there.
NO_KILL = 'kill() { echo "kill $*" >> "%s"; }; unset BASH_ENV\n'


class Analysis:
    def __init__(self, repo_root, tmp_path):
        self.dir = tmp_path
        self.analyses = tmp_path / "analyses"
        for d in ("fuzzer", "routersploit"):
            (self.analyses / d).mkdir(parents=True)
        (tmp_path / "bin").mkdir()
        (tmp_path / "firmae.config").write_text('get_scratch() { echo "%s/scratch/$1"; }\n' % tmp_path)
        shutil.copy(repo_root / "analyses" / "browser_user.sh", self.analyses)
        text = (repo_root / "analyses" / "analyses_all.sh").read_text()
        (self.analyses / "analyses_all.sh").write_text(text.replace("--kill-after=60", "--kill-after=1"))
        self.stub("bin/sleep", "exit 0")
        for name in ("initializer.py", "nmap.sh", "fuzzer/fuzzer.py", "routersploit/rsf.py"):
            self.stub("analyses/" + name, "exit 0")
        self.kills = tmp_path / "kills"
        (tmp_path / "no_kill").write_text(NO_KILL % self.kills)

    def stub(self, name, body):
        (self.dir / name).write_text("#!/bin/bash\n%s\n" % body)
        (self.dir / name).chmod(0o755)

    def run(self, limit=None, namespace=(), **extra):
        env = dict(os.environ, PATH="%s/bin:%s" % (self.dir, os.environ["PATH"]), T_DIR=str(self.dir), **extra)
        env.pop("FIRMAE_TIMEOUT_ANALYSIS_STEP", None)
        if limit is not None:
            env["FIRMAE_TIMEOUT_ANALYSIS_STEP"] = limit
        if not namespace:
            env["BASH_ENV"] = str(self.dir / "no_kill")
        res = subprocess.run([*namespace, "bash", "./analyses_all.sh", "5", "netgear", "192.0.2.1", "x"],
                             cwd=self.analyses, env=env, capture_output=True, text=True, timeout=60)
        assert res.returncode == 0, res.stderr
        log = self.dir / "scratch" / "5" / "analysis_log"
        self.result = (log / "result").read_text().strip()
        return dict(l.split() for l in (log / "steps").read_text().splitlines()), res.stdout


@pytest.fixture
def analysis(repo_root, tmp_path):
    return Analysis(repo_root, tmp_path)


def test_a_step_over_the_limit_is_ended_and_recorded(analysis):
    analysis.stub("analyses/nmap.sh", "exec /bin/sleep 5")
    steps, out = analysis.run("1")
    assert steps == {"initializer": "0", "nmap": "124", "fuzzer_ci": "0", "fuzzer_bof": "0", "rsf": "0"}
    assert analysis.result == "partial"
    assert "[!] step 'nmap' ran into its limit of 1 s (FIRMAE_TIMEOUT_ANALYSIS_STEP)" in out
    assert not analysis.kills.exists()          # not PID 1: only the step itself was ended


@pytest.mark.parametrize("step,stub", [("fuzzer_ci", "fuzzer/fuzzer.py"), ("rsf", "routersploit/rsf.py")])
def test_every_step_has_the_limit(analysis, step, stub):
    analysis.stub("analyses/" + stub, "[ $1 != bof ] || exit 0; exec /bin/sleep 5")
    assert analysis.run("1")[0][step] == "124"


def test_a_step_that_ignores_sigterm_is_recorded_the_same_way(analysis):
    analysis.stub("analyses/nmap.sh", "trap '' TERM; exec /bin/sleep 5")
    assert analysis.run("1")[0]["nmap"] == "124"


def test_the_time_of_a_step_does_not_depend_on_the_wall_clock(analysis):
    """$SECONDS does; without its special meaning it stands still, like after a step back."""
    with (analysis.dir / "no_kill").open("a") as f:
        f.write("unset SECONDS; SECONDS=0\n")
    analysis.stub("analyses/nmap.sh", "trap '' TERM; exec /bin/sleep 5")
    assert analysis.run("1")[0]["nmap"] == "124"


def test_a_step_that_was_killed_before_the_limit_is_not_a_timeout(analysis):
    analysis.stub("analyses/nmap.sh", "kill -KILL $$")
    steps, out = analysis.run("100")
    assert steps["nmap"] == "137" and "ran into its limit" not in out


@pytest.mark.parametrize("value,invalid", [
    (None, False), ("", False), ("0", False), ("000", False), ("90", False), (" 90 ", False), ("00090", False),
    ("604801", False), ("999999999999", False), ("1234567890123", True), ("-5", True), ("1.5", True),
    ("5m", True), ("0x10", True), ("1 2", True), ("$(touch PWNED)", True), ("a[$(touch PWNED)]", True),
])
def test_the_limit_is_read_like_the_other_ones(analysis, monkeypatch, value, invalid):
    analysis.stub("bin/timeout", 'echo "$2" >> "$T_DIR/limits"; shift 2; exec "$@"')
    analysis.stub("analyses/routersploit/rsf.py", "exit 0")
    _, out = analysis.run(value)
    monkeypatch.setenv("FIRMAE_TIMEOUT_ANALYSIS_STEP", value or "")
    expected = pipeline.stage_timeout("analysis_step", 14400) or 0
    # the first four are the steps; rsf comes with a `timeout` of its own
    limits = (analysis.dir / "limits").read_text().split()
    assert [int(l) for l in limits[:4]] == [expected] * 4
    assert ("is not a number of seconds" in out) == invalid
    assert not list(analysis.dir.glob("**/PWNED"))


def test_processes_that_left_the_step_are_ended_in_the_namespace(analysis):
    """run_mode.sh runs the script as PID 1 of a PID namespace. A process in a session
    of its own does not get the signals of `timeout`."""
    if subprocess.run(UNSHARE + ["true"], capture_output=True).returncode:
        pytest.skip("no unprivileged user namespaces here")
    count = 'wc -l < "$T_DIR/alive"'
    analysis.stub("analyses/nmap.sh", """
/usr/bin/setsid bash -c 'for i in {1..100}; do echo x >> "$T_DIR/alive"; /bin/sleep 0.05; done' &
exec /bin/sleep 5""")
    analysis.stub("analyses/fuzzer/fuzzer.py",
                  '[ "$1" = bof ] || { a=$(%s); /bin/sleep 0.4; echo "$a $(%s)" > "$T_DIR/counts"; }' % (count, count))
    # root in the namespace: "root" is refused as the browser's account, nothing is run for it
    steps, _ = analysis.run("1", UNSHARE, FIRMAE_BROWSER_USER="root")
    assert steps == {"initializer": "2", "nmap": "124", "fuzzer_ci": "0", "fuzzer_bof": "0", "rsf": "0"}
    before, after = map(int, (analysis.dir / "counts").read_text().split())
    assert before == after > 0
