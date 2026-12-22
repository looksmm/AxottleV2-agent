"""Restricted target command for a staged, single-domain subscription role."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

KIT = Path(__file__).resolve().parent
CONFIG = Path("/etc/axottle-delivery.json")
INVENTORY = Path("/etc/axottle-subscription.json")
CONTROL = Path("/usr/local/lib/axottle-subscription.py")
UNIT = "axottle-subscription-bootstrap.service"


def check_package(bootstrap, cfg):
    for name in ("control.py", "compose.yml", "Caddyfile", "snapshot.cjs", "refresh.py",
                 bootstrap["SERVICE"], bootstrap["TIMER"]):
        source = KIT / name
        if source.is_symlink() or not source.is_file() or source.stat().st_size == 0:
            raise ValueError()
    bootstrap["frontend"](KIT / "horizon.tar.gz", cfg["HorizonSHA256"])


def systemctl(*args):
    return subprocess.run(
        ["/usr/bin/systemctl", *args, UNIT], check=True, timeout=6,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root"},
    ).stdout.strip()


def handle(action):
    if action not in ("check", "install", "update"):
        raise ValueError()
    # Never consult the origin controller or forward an operator's command line.
    bootstrap = runpy.run_path(str(KIT / "bootstrap.py"))
    cfg = bootstrap["load_config"](CONFIG)
    identity = {k: cfg[k] for k in bootstrap["IDENTITY"]}
    if systemctl("show", "-p", "LoadState", "--value") != b"loaded":
        raise ValueError()
    state = systemctl("show", "-p", "ActiveState", "--value")
    if state in (b"activating", b"active", b"deactivating"):
        return dict(identity, Installation="running")
    if state not in (b"inactive", b"failed"):
        raise ValueError()
    if action == "check" and state == b"failed":
        return dict(identity, Installation="failed")
    installed = os.path.lexists(INVENTORY)
    if installed and json.loads(INVENTORY.read_text()) != bootstrap["inventory"](cfg):
        raise ValueError()
    if action == "install":
        check_package(bootstrap, cfg)
        # A oneshot service serializes duplicate starts and survives SSH logout.
        # The installer verifies pre-existing files under its own exclusive lock.
        systemctl("start", "--no-block")
        return dict(identity, Installation="running")
    if not installed:
        if action != "check":
            raise ValueError()
        check_package(bootstrap, cfg)
        return dict(identity, Installation="staged")
    if state == b"failed":
        raise ValueError()
    # From here onwards use the same fixed controller as an existing target.
    os.execve("/usr/bin/python3", ["python3", "-I", "-B", str(CONTROL)],
              {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "SSH_ORIGINAL_COMMAND": action})


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 1 or os.geteuid() != 0:
        sys.exit(1)
    try:
        print(json.dumps(handle(os.environ.get("SSH_ORIGINAL_COMMAND", ""))))
    except Exception:
        sys.exit(1)
