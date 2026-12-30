"""Host-side orchestration of FirmAE (what run.sh used to do)."""

import time

MANAGED_CONTAINER_LABEL = "org.firmae.managed=true"

# Before a container is stopped: let the pipeline clean up after itself
# (SIGTERM: it unmounts, detaches its loop devices, removes its TAPs), then
# detach whatever loop device it attached and still holds. Loop devices are
# the kernel's, not the container's: `docker stop` alone leaves an attached
# one behind on the Docker host (measured).
# SIGTERM goes to the pipeline's process group (its `docker exec` session), as
# the GUI's Stop does on the host: run_mode.sh runs its tool in the foreground
# and bash holds its trap back until that ends, so with a signal to python alone
# the pipeline outlived the grace period and was killed uncleaned (measured).
# "[p]ython3": the pattern does not match this script's own command line.
STOP_PIPELINE = (
    'for p in $(pgrep -f "[p]ython3 -m firmae"); do ps -o pgid= -p "$p"; done | sort -u | '
    '{ rc=1; while read -r g; do [ "$g" -gt 1 ] && kill -TERM -- "-$g" && rc=0; done; exit $rc; }')
FIND_PIPELINE = ("pgrep", "-f", "python3 -m firmae")      # exit status 1: no such process
RELEASE_LOOPS = 'cd /work/FirmAE && source ./firmae.config && release_container_loops'


def wind_down(in_container, grace=20):
    """What must happen in a FirmAE container before `docker stop` or `docker rm -f`,
    for docker-helper.py and the panel. in_container(argv, timeout) runs argv with
    `docker exec` and returns its exit status, None when that failed. The pipeline
    gets `grace` seconds to end, also when Docker does not answer any more."""
    if in_container(["bash", "-c", STOP_PIPELINE], 30) == 0:
        end = time.monotonic() + grace
        for _ in range(grace):
            if in_container(list(FIND_PIPELINE), 20) == 1 or time.monotonic() >= end:
                break
            time.sleep(1)
    in_container(["bash", "-c", RELEASE_LOOPS], 60)
