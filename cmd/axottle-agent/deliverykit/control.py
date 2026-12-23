"""Narrow SSH forced command for one bound subscription domain. No shell inputs."""
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen

ROOT = Path("/opt/axottle-subscription")
CONFIG = Path("/etc/axottle-subscription.json")
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"


def require(condition):
    if not condition:
        raise ValueError("Check did not pass")


def run(*args, timeout=7, stdin=None):
    return subprocess.run(args, input=stdin, check=True, timeout=timeout,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root"}).stdout.strip()


def request(domain, ip, path, agent=BROWSER, cookie="", method="GET"):
    # Always validate the public certificate, even before DNS points to this host.
    conn = http.client.HTTPSConnection(domain, timeout=4)
    try:
        conn.sock = ssl.create_default_context().wrap_socket(
            socket.create_connection((ip, 443), timeout=4), server_hostname=domain)
        days = int((ssl.cert_time_to_seconds(conn.sock.getpeercert()["notAfter"]) - time.time()) // 86400)
        headers = {"User-Agent": agent, "Connection": "close",
                   "Accept": "text/html" if agent == BROWSER else "*/*"}
        if cookie:
            headers["Cookie"] = cookie
        conn.request(method, path, headers=headers)
        res = conn.getresponse()
        data = res.read(8 << 20)
        require(len(data) < 8 << 20)
        return res.status, data, res.getheader("set-cookie", "").split(";")[0], days
    finally:
        conn.close()


def probe(s, ip):
    code, _, _, days = request(s["Domain"], ip, s["Probe"])
    require(code == 204 and days >= 1)
    return days


def verify_links(s, ip):
    probe(s, ip)
    if s.get("CheckManager"):
        code = request(s["Domain"], ip, "/.well-known/axottle-franchise-bind", method="POST")[0]
        require(code == 403)
    # The monitoring subscription is never written to stdout, argv or a file.
    user = s["ProbeUser"]
    require(re.fullmatch(r"[a-zA-Z0-9_-]+", user))
    sql = "select short_uuid from users where username='" + user + "' and status='ACTIVE' and expire_at>now()"
    key = run("docker", "exec", "-i", s["Database"], "sh", "-c",
              'exec psql -XAtq -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"',
              stdin=sql.encode()).decode()
    require(re.fullmatch(r"[a-zA-Z0-9_-]+", key))
    path = "/" + (s["Prefix"] + "/" if s["Prefix"] else "") + key
    code, html, session, _ = request(s["Domain"], ip, path)
    asset = re.search(rb'"/(assets/horizon-([0-9a-f]{64})\.js)"', html)
    require(code == 200 and b"data-panel=" in html and session and asset)
    code, js, _, _ = request(s["Domain"], ip, "/" + asset[1].decode(), cookie=session)
    require(code == 200 and hashlib.sha256(js).hexdigest().encode() == asset[2])
    for client in ("Happ/3.5.0", "INCY/1.0"):
        code, data, _, _ = request(s["Domain"], ip, path, agent=client)
        require(code == 200 and data.strip())
        if s.get("ExpectJSON"):
            payload = json.loads(data)
            items = payload if isinstance(payload, list) else [payload]
            require(items and all(isinstance(item, dict) and item.get("outbounds") for item in items))


WATCH = Path("/run/axottle-subscription-health")


def monitor(s):
    healthy = False
    try:
        verify_links(s, s["Target"])
        healthy = True
    finally:
        with tempfile.NamedTemporaryFile(mode="w", dir=WATCH.parent, delete=False) as tmp:
            json.dump({"host": s["Domain"], "ip": s["Target"], "healthy": healthy,
                       "checked": int(time.time())}, tmp)
        os.replace(tmp.name, WATCH)


def health(s):
    try:
        last = json.loads(WATCH.read_text())
        if (last["host"] == s["Domain"] and last["ip"] == s["Target"]
                and 0 <= time.time() - last["checked"] < 660):
            return {"Checked": last["checked"], "Healthy": last["healthy"] is True}
    except (OSError, KeyError, TypeError, ValueError):
        pass
    return {}


def cloudflare(s, new=None):
    zone, record = s["Zone"], s["Record"]
    require(all(re.fullmatch("[a-f0-9]{32}", value) for value in (zone, record)))
    base = "https://api.cloudflare.com/client/v4/zones/" + zone + "/dns_records"
    headers = {"Authorization": "Bearer " + Path(s["TokenFile"]).read_text().strip(),
               "Content-Type": "application/json"}
    if new:
        require(new in (s["Target"], s["Origin"]))
        req = Request(base + "/" + record, method="PATCH", headers=headers,
                      data=json.dumps({"content": new}).encode())
    else:
        req = Request(base + "?name=" + s["Domain"], headers=headers)
    with urlopen(req, timeout=5) as response:
        payload = json.load(response)
    require(payload["success"])
    records = [payload["result"]] if new else payload["result"]
    require(len(records) == 1)
    row = records[0]
    require(row["id"] == record and row["type"] == "A" and row["name"] == s["Domain"]
            and row["proxied"] is False and row["content"] in (s["Origin"], s["Target"]))
    return row["content"]


def origin(s, op):
    require(op in ("status", "move", "rollback"))
    before = cloudflare(s)
    try:
        probe(s, s["Origin"])
        healthy = True
    except Exception:
        healthy = False
    if op != "status":
        source, dest = (s["Origin"], s["Target"]) if op == "move" else (s["Target"], s["Origin"])
        require(healthy and before == source)
        verify_links(s, dest)
        # Re-read after the slower end-to-end checks; never overwrite a third IP.
        require(cloudflare(s) == source)
        try:
            require(cloudflare(s, dest) == dest)
        except Exception:
            # PATCH may have committed even if the response timed out.
            if cloudflare(s) != dest:
                raise
        before = cloudflare(s)
        require(before == dest)
    return {"Current": before, "OriginReady": healthy, **health(s)}


def target(s, op):
    require(op in ("check", "install", "update"))
    os.chdir(ROOT)
    if op in ("install", "update"):
        # Artifacts and credentials are pre-staged by the host administrator.
        # Only the two pinned images and the fixed local Compose file can run.
        run("docker", "compose", "config", "-q")
        run("docker", "compose", "up", "-d", "--pull", "never", "--wait",
            "--wait-timeout", "65", timeout=76)
        run("systemctl", "enable", "--now", "axottle-page-refresh.timer")
        run("systemctl", "start", "--no-block", "axottle-page-refresh.service")
    result = {}
    try:
        state = json.loads(run("docker", "inspect", "-f", "{{json .State}}", "remnawave-subscription-page"))
        result["Installed"] = True
        if not state.get("Running"):
            return dict(result, Problem="page_stopped")
        if (state.get("Health") or {}).get("Status") != "healthy":
            return dict(result, Problem="page_unhealthy")
    except subprocess.CalledProcessError:
        return result
    try:
        result["Days"] = probe(s, "127.0.0.1")
        result["HTTPS"] = True
    except Exception:
        result["HTTPS"] = False
    try:
        run("systemctl", "is-active", "--quiet", "axottle-page-refresh.timer")
        snap = json.loads(run("docker", "exec", "-i", "remnawave-subscription-page", "node", "-",
                              stdin=(ROOT / "snapshot.cjs").read_bytes(), timeout=8))
        loaded = Path("/var/lib/axottle-page-refresh/loaded").read_text().strip()
        require(snap["size"] > 0 and loaded and loaded == snap["digest"])
        result.update(Synced=True, Pages=snap["size"])
    except Exception:
        result["Synced"] = False
    return result


def main():
    os.umask(0o077)
    cfg = json.loads(CONFIG.read_text())
    reply = {k: cfg[k] for k in ("Domain", "Target", "Origin", "Prefix")}
    role, op = cfg["Role"], os.environ.get("SSH_ORIGINAL_COMMAND", "")
    require(role in ("origin", "target"))
    if sys.argv[1:] == ["monitor"] and role == "origin" and not op:
        return monitor(cfg)
    with open("/run/axottle-subscription.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            reply.update((origin if role == "origin" else target)(cfg, op))
        except BlockingIOError:
            reply["Problem"] = "busy"
    print(json.dumps(reply))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(1)
