"""Refresh cached Remnawave subscription pages after a validated configuration change."""
import datetime
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

CONTAINER = "remnawave-subscription-page"
WORKER = "remnawave-subpage"
SNAPSHOT = Path(__file__).with_name("snapshot.cjs")
STATE = Path("/var/lib/axottle-page-refresh")


class CheckFailed(Exception):
    pass


def docker(*args, stdin=None, timeout=25, logs=False):
    # Never echo command output on errors. Docker logs may contain private URLs.
    try:
        result = subprocess.run(
            ["/usr/bin/docker", *args], input=stdin, timeout=timeout,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if logs else subprocess.DEVNULL,
            check=True,
        )
        return result.stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        raise CheckFailed("Docker command did not complete") from None


def snapshot():
    output = docker("exec", "-i", CONTAINER, "node", "-", stdin=SNAPSHOT.read_bytes())
    try:
        result = json.loads(output)
        if (type(result["size"]) is int and result["size"] > 0
                and re.fullmatch("[0-9a-f]{64}", result["digest"])):
            return result["digest"], result["size"]
    except (ValueError, KeyError, TypeError):
        pass
    raise CheckFailed("Invalid subscription page snapshot")


def worker():
    pid = docker("exec", CONTAINER, "pm2", "pid", WORKER, timeout=6)
    if not re.fullmatch("[1-9][0-9]*", pid):
        raise CheckFailed("Expected one running subscription page worker")
    return pid


def reload_worker(count):
    previous = worker()
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    docker("exec", CONTAINER, "pm2", "reload", WORKER, timeout=32)
    for _ in range(6):
        lines = docker("logs", "--tail", "180", "--since", stamp, CONTAINER, logs=True, timeout=6)
        if ("[FATAL]" not in lines and f"Found {count} subscription page configs" in lines
                and "Subpage configs are loaded successfully" in lines and worker() != previous):
            return
        time.sleep(1)
    raise CheckFailed("New worker did not confirm loading all subscription pages")


def write(path, value):
    pending = path.with_suffix(".tmp")
    pending.write_text(value + "\n")
    pending.replace(path)


def refresh(state):
    current = state / "loaded"
    attempt = state / "attempt"
    desired, count = snapshot()
    if current.exists() and current.read_text().strip() == desired:
        return
    if (attempt.exists() and attempt.read_text().strip() == desired
            and 0 <= time.time() - attempt.stat().st_mtime < 300):
        return
    # Coalesce a burst of saves. Never reload on an incomplete or changing read.
    time.sleep(2)
    if snapshot() != (desired, count):
        print("Subscription pages are still changing, deferring")
        return
    write(attempt, desired)
    current.unlink(missing_ok=True)
    reload_worker(count)
    # A save racing the reload must be picked up on the next pass, even if
    # the operator restored the original settings in the meantime.
    if snapshot() != (desired, count):
        attempt.unlink(missing_ok=True)
        raise CheckFailed("Page set changed during refresh")
    write(current, desired)
    attempt.unlink(missing_ok=True)
    print(f"Confirmed {count} subscription pages after graceful worker reload")


def main():
    os.umask(0o077)
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refresh(STATE)


if __name__ == "__main__":
    try:
        main()
    except BlockingIOError:
        sys.exit(0)
    except (CheckFailed, OSError):
        sys.exit("Could not verify or reload subscription pages. Will retry automatically.")
