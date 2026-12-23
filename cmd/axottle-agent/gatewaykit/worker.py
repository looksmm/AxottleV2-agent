"""One fixed partner gateway for the node's existing subscription installation."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import partner_edge as edge

ROOT = edge.ROOT
OVERLAY = ROOT / ".partner-edge"
GATE = OVERLAY / "gateway"
OVERRIDE = ROOT / "compose.override.yaml"
PENDING = OVERLAY / ".agent-pending"
SERVICE = "axottle-domain-gate"
ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}
MIN_SEQUENCE = 32


def version(value):
    edge.require(re.fullmatch(r"(?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){2}", value), "release")
    return tuple(map(int, value.split(".")))


class Redirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        dest = urlsplit(newurl)
        edge.require(dest.scheme == "https" and dest.netloc == "release-assets.githubusercontent.com",
                     "release host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def binary(release):
    version(release)
    machine = platform.machine()
    arch = ARCHES[machine]
    name = f"AxottleV2-{release}-linux-{arch}.tar.gz"
    url = f"https://github.com/looksmm/AxottleV2/releases/download/v{release}/"
    client = build_opener(ProxyHandler({}), Redirects())

    def fetch(filename, limit):
        dst = HERE / filename
        with client.open(url + filename, timeout=30) as reply, dst.open("xb") as out:
            size = 0
            while chunk := reply.read(131072):
                size += len(chunk)
                edge.require(size <= limit, "oversize release")
                out.write(chunk)
        return dst

    # A tag name alone cannot bind a signed archive to this version or CPU.
    key = HERE / "release-v1.pub"
    edge.require(digest(key) == edge.FINGERPRINT, "release key")
    sig = fetch("fork-manifest.sig", 8192)
    raw = fetch("fork-manifest.json", 65536).read_bytes()
    subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(key), "-signature", str(sig)],
                   input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10)
    manifest = json.loads(raw)
    item = manifest["linux"][arch]
    edge.require(manifest["purpose"] == "AxottleV2-release-v1" and manifest["repository"] == "looksmm/AxottleV2"
                 and manifest["version"] == release and manifest["sequence"] >= MIN_SEQUENCE
                 and item["archive"] == name and 0 < item["size"] <= 256 << 20, "release manifest")
    fetch(name + ".sig", 8192)
    archive = fetch(name, item["size"])
    edge.require(archive.stat().st_size == item["size"] and digest(archive) == item["sha256"], "release digest")
    return edge.verified_binary(archive, key, machine)


def trusted(path, mode):
    info = path.lstat()
    edge.require(info.st_uid == os.geteuid() and info.st_mode == mode, "file type or mode")


def primary(job):
    trusted(ROOT, stat.S_IFDIR | 0o700)
    for name in (".env", "page.env"):
        trusted(ROOT / name, stat.S_IFREG | 0o600)
    for name in ("Caddyfile", "compose.yml"):
        trusted(ROOT / name, stat.S_IFREG | 0o644)
        edge.require((ROOT / name).read_bytes() == (HERE / name).read_bytes(), "base changed")
    fields = {"SUB_DOMAIN", "SUB_ORIGIN", "SUB_PROBE", "SUB_ROOT_REDIRECT"}
    env = edge.settings(ROOT / ".env", fields)
    edge.require(all(line.strip().startswith("#") or not line.strip() or line.partition("=")[0] in fields
                     for line in edge.private(ROOT / ".env").splitlines()), "unexpected Compose settings")
    edge.require(env.get("SUB_DOMAIN") == job["Domain"] and env.get("SUB_ORIGIN") == job["Origin"]
                 and env.get("SUB_PROBE", "/_axottle_probe_204") == "/_axottle_probe_204", "wrong primary")
    prefix = edge.settings(ROOT / "page.env", {"CUSTOM_SUB_PREFIX"}).get("CUSTOM_SUB_PREFIX", "")
    edge.require(prefix.strip("/") == job["Prefix"], "wrong prefix")


def docker(*args, timeout=8):
    return subprocess.run(
        ["/usr/bin/docker", *args], cwd=ROOT, timeout=timeout, check=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root"},
    ).stdout.strip()


def containers(active, repair=False):
    # Include orphans when checking for conflicts. Do not inspect process
    # environments (page credentials) or the contents of health-check logs.
    ids = docker("ps", "--all", "--quiet", "--no-trunc", "--filter",
                 "label=com.docker.compose.project=axottle-subscription").decode().splitlines()
    edge.require(len(ids) in (2, 3), "unexpected containers")
    fields = ('{{index .Config.Labels "com.docker.compose.service"}} {{.State.Running}} '
              '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{json .Mounts}}')
    actual = {}
    for line in docker("inspect", "-f", fields, *ids).decode().splitlines():
        name, running, status, data = line.split(" ", 3)
        edge.require(name not in actual and name in ("page", "caddy", SERVICE), "unexpected service")
        if name == SERVICE and not active:
            edge.require(PENDING.is_file(), "unmanaged gateway")
        elif name != SERVICE or not repair:
            edge.require(running == "true" and (name == "caddy" or status == "healthy"), "unhealthy")
        actual[name] = {m["Destination"]: m for m in json.loads(data)}
    edge.require("page" in actual and "caddy" in actual, "missing primary")
    for volume in ("data", "config"):
        item = actual["caddy"]["/" + volume]
        edge.require(item["Type"] == "volume" and item["Name"] == "axottle-subscription_" + volume,
                     "unexpected caddy volume")
    mounts = [("caddy", (OVERLAY if active else ROOT) / "Caddyfile", "/etc/caddy/Caddyfile"),
              ("page", ROOT / "horizon", "/opt/app/frontend")]
    if SERVICE in actual or active:
        mounts.append((SERVICE, GATE, "/opt/edge"))
    for name, path, target in mounts:
        item = actual[name][target]
        edge.require(item["Type"] == "bind" and item["Source"] == str(path) and not item["RW"],
                     "mount mismatch")


def health(job, active):
    containers(active)
    probe = runpy.run_path(str(HERE / "control.py"))["probe"]
    probe({"Domain": job["Domain"], "Probe": "/_axottle_probe_204"}, "127.0.0.1")


def inputs(job, path, previous=False):
    config, cred, token = edge.inputs(ROOT, job["CoreURL"], path)
    digest = hashlib.sha256(cred["Key"].encode()).hexdigest()
    edge.require(cred["IP"] == job["Target"] and (digest == job["KeySHA256"] or
                 previous and digest == job.get("PreviousSHA256")) and
                 config["Prefix"] == job["Prefix"], "gateway mismatch")
    return config, cred, token


def staged(job):
    trusted(OVERLAY, stat.S_IFDIR | 0o700)
    trusted(OVERLAY / "activation.sha256", stat.S_IFREG | 0o400)
    edge.require(edge.snapshot(ROOT, OVERLAY) == edge.private(OVERLAY / "activation.sha256"),
                 "changed after staging")
    config, cred, token = inputs(job, GATE / "edge.json", previous=True)
    edge.require(config == json.loads((GATE / "gate.json").read_bytes()) and
                 token == edge.private(GATE / "page.token") and
                 (OVERLAY / "Caddyfile").read_text() == edge.caddyfile((ROOT / "Caddyfile").read_text()) and
                 (OVERLAY / OVERRIDE.name).read_bytes() == (edge.KIT / OVERRIDE.name).read_bytes(),
                 "mismatched installation")
    return hashlib.sha256(cred["Key"].encode()).hexdigest() != job["KeySHA256"]


def receipt(release):
    return json.dumps({"release": release, "sha256": digest(GATE / "axottle")}).encode()


def current(release):
    path = OVERLAY / ".agent-release"
    if not os.path.lexists(path):
        return False
    trusted(path, stat.S_IFREG | 0o400)
    info = json.loads(edge.private(path))
    edge.require(info["sha256"] == digest(GATE / "axottle"), "gateway digest")
    edge.require(version(info["release"]) <= version(release), "gateway downgrade")
    return info["release"] == release


def inspect(job):
    primary(job)
    active = os.path.lexists(OVERRIDE)
    if active:
        edge.require(not OVERRIDE.is_symlink() and (OVERLAY / OVERRIDE.name).samefile(OVERRIDE),
                     "different gateway")
        rekey = staged(job)
        if not current(job["Release"]) or rekey:
            # After re-enrolment the old registry credential is already invalid.
            # Still require the exact installation, mounts and primary route.
            containers(True, repair=True)
            runpy.run_path(str(HERE / "control.py"))["probe"](
                {"Domain": job["Domain"], "Probe": "/_axottle_probe_204"}, "127.0.0.1")
            return "outdated"
    else:
        edge.check_base(ROOT)
        if os.path.lexists(OVERLAY):
            # Resume only a partial installation created here for this exact task.
            trusted(PENDING, stat.S_IFREG | 0o400)
            edge.require(version(edge.private(PENDING)) <= version(job["Release"]), "unmanaged staged gateway")
            staged(job)
    try:
        health(job, active)
    except Exception:
        return "activation" if active else "prerequisites"
    return "ready" if active else "missing"


def restart():
    docker("compose", "up", "-d", "--no-deps", "--pull", "never", "--wait", "--wait-timeout",
           "60", "--force-recreate", SERVICE, timeout=90)


def upgrade(job, active=True):
    # Stage outside the mounted directory. Keep the old binary and binding
    # until the replacement confirms both its health and the primary route.
    desired = inputs(job, HERE / "edge.json")
    payload = binary(job["Release"])
    edge.require(inspect(job) == ("outdated" if active else "missing"), "installation changed")
    edge.require(desired == inputs(job, HERE / "edge.json"), "configuration changed")
    with tempfile.TemporaryDirectory(dir=OVERLAY, prefix=".upgrade-") as work:
        saved = {}
        def replace(path, data, mode, owner=None):
            temp = Path(work) / path.name
            edge.write(temp, data, mode, owner)
            old = None
            if path.exists():
                old = temp.with_suffix(".backup")
                os.link(path, old)
            saved[path] = old
            temp.replace(path)

        try:
            if staged(job):
                replace(GATE / "edge.json", json.dumps(desired[1]).encode(), 0o400, edge.UID)
            replace(GATE / "axottle", payload, 0o555)
            replace(OVERLAY / "activation.sha256", edge.snapshot(ROOT, OVERLAY).encode(), 0o400)
            replace(OVERLAY / ".agent-release", receipt(job["Release"]), 0o400)
            if active:
                restart()
                health(job, True)
            else:
                replace(PENDING, job["Release"].encode(), 0o400)
        except Exception:
            for path, backup in reversed(saved.items()):
                if backup is None:
                    path.unlink(missing_ok=True)
                else:
                    backup.replace(path)
            if active:
                restart()
            raise


def install(job):
    config, cred, token = inputs(job, HERE / "edge.json")
    if not OVERLAY.exists():
        payload = binary(job["Release"])
        edge.require(inspect(job) == "missing", "primary changed while downloading")
        edge.require((config, cred, token) == inputs(job, HERE / "edge.json"), "configuration changed")
        edge.stage(ROOT, payload, config, cred, token, Path("/etc/ssl/certs/ca-certificates.crt").read_bytes())
        edge.write(PENDING, job["Release"].encode(), 0o400)
        edge.write(OVERLAY / ".agent-release", receipt(job["Release"]), 0o400)
    elif not current(job["Release"]) or staged(job):
        upgrade(job, active=False)
    edge.require(not staged(job) and current(job["Release"]), "stale staging")
    # The stock installer rolls back a failed Caddy start. Also verify the
    # primary TLS route through localhost before accepting the new overlay.
    edge.activate(ROOT)
    try:
        for attempt in range(3):
            try:
                health(job, True)
                break
            except Exception:
                if attempt == 2:
                    raise
                time.sleep(2)
    except Exception:
        if not OVERRIDE.is_symlink() and OVERRIDE.samefile(OVERLAY / OVERRIDE.name):
            OVERRIDE.unlink()
            docker("compose", "-f", "compose.yml", "up", "-d", "--no-deps", "--pull", "never",
                   "--wait", "--wait-timeout", "60", "caddy", timeout=90)
            health(job, False)
        raise
    PENDING.unlink()


def operation(action):
    with open("/run/axottle-subscription.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "busy"
        job = json.loads(edge.private(HERE / "job.json"))
        state = inspect(job)
        if action == "install" and state in ("missing", "outdated"):
            if state == "missing":
                install(job)
            else:
                upgrade(job)
            return inspect(job)
        return state


if __name__ == "__main__":
    os.umask(0o077)
    if (len(sys.argv) != 2 or sys.argv[1] not in ("check", "install") or os.geteuid() != 0
            or HERE.parent != Path("/run") or not HERE.name.startswith("axottle-gateway-")):
        sys.exit(1)
    action = sys.argv[1]
    result = "conflict"
    try:
        result = operation(action)
    except Exception:
        pass
    finally:
        if action == "install":
            shutil.rmtree(HERE)
    if action == "check":
        print(result)
    elif result != "ready":
        sys.exit(1)
