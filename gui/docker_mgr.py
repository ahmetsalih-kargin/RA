"""Docker environment inspection and container management for FirmAE GUI.

All Docker CLI invocations use argument lists (shell=False) and strict validation.
"""

import json
import re
import shutil
import subprocess
import threading
import time

from firmae import MANAGED_CONTAINER_LABEL, wind_down
from .security import is_valid_container

# Containers that are being stopped: a second click must not cut off their cleanup
_stopping = set()
_stopping_lock = threading.Lock()

# The status endpoint also checks the host (up to 5 s for WSL). Keep the
# combined Docker queries within the remaining HTTP request budget.
STATUS_TIMEOUT = 4.0


def docker_available():
    return shutil.which("docker") is not None


def _run_docker(args, timeout=15):
    try:
        res = subprocess.run(
            ["docker"] + args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return (
            res.returncode,
            res.stdout.decode("utf-8", errors="replace"),
            res.stderr.decode("utf-8", errors="replace"),
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, "", str(e)


def get_docker_status():
    """Return Docker daemon status, fcore image availability, and FirmAE containers."""
    if not docker_available():
        return {
            "cli_installed": False,
            "daemon_running": False,
            "image_ready": False,
            "image_name": "fcore:24.04",
            "apparmor": False,
            "containers": [],
            "error": "docker CLI not found in PATH",
        }

    deadline = time.monotonic() + STATUS_TIMEOUT
    rc, out, err = _run_docker(["info", "--format", "{{json .}}"], timeout=STATUS_TIMEOUT)
    if rc != 0:
        return {
            "cli_installed": True,
            "daemon_running": False,
            "image_ready": False,
            "image_name": "fcore:24.04",
            "apparmor": False,
            "containers": [],
            "error": err.strip() or "Docker daemon is not reachable",
        }

    apparmor = False
    try:
        info = json.loads(out)
        sec_opts = info.get("SecurityOptions") or []
        apparmor = any(isinstance(o, str) and "name=apparmor" in o for o in sec_opts)
    except ValueError:
        pass

    # Check fcore image(s)
    remaining = deadline - time.monotonic()
    rc_img, out_img, image_error = -1, "", "Docker status timeout"
    if remaining > 0:
        rc_img, out_img, image_error = _run_docker(
            ["images", "--format", "{{.Repository}}:{{.Tag}}"], timeout=remaining)
    images = [line.strip() for line in out_img.splitlines() if line.strip()] if rc_img == 0 else []
    fcore_images = [im for im in images if im.startswith("fcore:")]
    image_ready = len(fcore_images) > 0
    image_name = "fcore:24.04" if "fcore:24.04" in fcore_images else (fcore_images[0] if fcore_images else "fcore:24.04")

    remaining = deadline - time.monotonic()
    containers, container_error = _query_containers(remaining) if remaining > 0 else ([], "")
    error = (image_error.strip() or "Docker image query failed") if rc_img else ""
    if not error and time.monotonic() >= deadline:
        error = "Docker status timeout"
    error = error or container_error
    return {
        "cli_installed": True,
        "daemon_running": True,
        "image_ready": image_ready,
        "image_name": image_name,
        "fcore_images": fcore_images,
        "apparmor": apparmor,
        "containers": containers,
        "error": error,
    }


def list_containers(timeout=10):
    """List containers explicitly labeled for management by FirmAE."""
    return _query_containers(timeout)[0]


def _query_containers(timeout):
    """(containers, error). The error carries the exit code only, no stderr."""
    if not docker_available():
        return [], ""
    rc, out, _ = _run_docker(
        ["ps", "-a", "--no-trunc", "--filter", "label=" + MANAGED_CONTAINER_LABEL,
         "--format", "{{json .}}"],
        timeout=timeout,
    )
    if rc != 0:
        return [], "Docker container query failed (exit %d)" % rc

    result = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        image = str(row.get("Image", ""))
        names = str(row.get("Names", ""))
        result.append({
            "id": str(row.get("ID", "")),
            "name": names,
            "image": image,
            "status": str(row.get("Status", "")),
            "state": str(row.get("State", "")),
            "ports": str(row.get("Ports", "")),
            "created": str(row.get("CreatedAt", "")),
        })
    return result, ""


def _managed_container(identifier):
    """The one FirmAE container (list_containers) with this ID or name, else None."""
    matches = {c["id"]: c for c in list_containers()
               if identifier in (c["id"], c["id"][:12], c["name"])}
    return matches.popitem()[1] if len(matches) == 1 else None


def _wind_down(container_id):
    def in_container(argv, timeout):
        rc = _run_docker(["exec", container_id] + argv, timeout=timeout)[0]
        return None if rc < 0 else rc
    wind_down(in_container)


def container_action(container_id, action):
    """Run stop / restart / remove on a validated container ID/name. A running pipeline
    first gets the time to clean up, which can take a minute (firmae/__init__.py)."""
    if not is_valid_container(container_id):
        return False, "Invalid container identifier"
    if action not in ("stop", "remove", "restart"):
        return False, f"Unsupported container action: {action}"

    container = _managed_container(container_id)
    if not container:
        return False, "Container not found among FirmAE containers"
    container_id = container["id"]
    with _stopping_lock:
        if container_id in _stopping:
            return False, "This container is already being stopped"
        _stopping.add(container_id)
    try:
        if container["state"] not in ("created", "exited", "dead"):
            _wind_down(container_id)
        command = ["rm", "-f"] if action == "remove" else [action]
        rc, out, err = _run_docker(command + [container_id], timeout=30)
    finally:
        with _stopping_lock:
            _stopping.discard(container_id)

    if rc != 0:
        # docker-helper.py removes its container itself once the pipeline has ended
        if action != "restart" and re.search(r"(?i)no such container|already in progress", err):
            return True, "OK"
        return False, err.strip() or out.strip() or "Docker command failed"
    return True, out.strip() or "OK"


def container_logs(container_id, tail=200):
    """Fetch recent logs from a FirmAE container."""
    if not is_valid_container(container_id):
        return None, "Invalid container identifier"
    container = _managed_container(container_id)
    if not container:
        return None, "Container not found among FirmAE containers"

    tail_n = str(min(max(int(tail), 10), 2000))
    rc, out, err = _run_docker(["logs", "--tail", tail_n, container["id"]], timeout=15)
    if rc != 0:
        return None, err.strip() or "Failed to fetch logs"
    combined = out + (("\n" + err) if err else "")
    return combined, ""
