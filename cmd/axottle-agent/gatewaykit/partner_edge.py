"""Stage the optional gateway for a prepared primary subscription server."""
import argparse
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
KIT = HERE / "partner-edge"
ROOT = Path("/opt/axottle-subscription")
KEY = HERE.parents[1] / "internal/releasechannel/release-v1.pub"
FINGERPRINT = "ab771d00619ef0bd6c66b89b64902c1b18dab53725049aa87c7d02567de003e6"
UID = 65532
ASK = "    on_demand_tls {\n        ask http://axottle-domain-gate:3011/internal/franchise-tls\n    }\n"


class SetupError(Exception):
    pass


def require(ok, message):
    if not ok:
        raise SetupError(message)


def verified_binary(archive, key, machine):
    require(hashlib.sha256(key.read_bytes()).hexdigest() == FINGERPRINT, "Не совпадает ключ выпуска.")
    require(0 < archive.stat().st_size <= 256 << 20, "Проверьте размер архива.")
    data = archive.read_bytes()
    signature = archive.with_name(archive.name + ".sig")
    # Verify the same bytes we inspect. Never extract paths or run the panel installer.
    status = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(key), "-signature", str(signature)],
        input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
    )
    require(status.returncode == 0, "Подпись архива не подтверждена.")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        item = tar.getmember("axottle")
        require(item.isfile() and 0 < item.size <= 256 << 20, "Неверный файл axottle.")
        binary = tar.extractfile(item).read()
    arch = {"x86_64": 62, "aarch64": 183}.get(machine)
    require(binary[:6] == b"\x7fELF\x02\x01" and int.from_bytes(binary[18:20], "little") == arch,
            "Нужен архив Linux для архитектуры сервера.")
    require(b"/internal/franchise-edge-health" in binary, "В выпуске нет проверки готовности шлюза.")
    return binary


def private(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and not st.st_mode & 0o077 and st.st_size <= 65536,
            "Нужен обычный закрытый файл до 64 КиБ с правами 0600.")
    return path.read_text()


def settings(path, fields):
    values = {}
    for raw in private(path).splitlines():
        # A forced page overrides the user's External Squad for every partner.
        # Reject alternate Compose syntax too, including a bare inherited value.
        if ("SUBPAGE_CONFIG_UUID" in fields and
                re.match(r"^\s*(?:export\s+)?SUBPAGE_CONFIG_UUID\b", raw) and
                raw.strip() != "SUBPAGE_CONFIG_UUID=00000000-0000-0000-0000-000000000000"):
            raise SetupError("Уберите SUBPAGE_CONFIG_UUID из page.env для выбора страницы по группе.")
        key, sep, value = raw.strip().partition("=")
        if key.strip() not in fields:
            continue
        require(sep and key == key.strip() and key not in values and
                re.fullmatch(r"[A-Za-z0-9._~:/+=-]*", value), "Нужны однозначные строки KEY=value.")
        values[key] = value
    return values


def origin(value):
    parsed = urlsplit(value)
    require(parsed.scheme == "https" and parsed.hostname and parsed.netloc == parsed.hostname and
            not parsed.query and not parsed.fragment and parsed.path in ("", "/") and
            re.fullmatch(r"[a-z0-9.-]+", parsed.hostname), "Укажите отдельный HTTPS-адрес без пути.")
    return "https://" + parsed.hostname


def inputs(root, core, edge_file):
    main = settings(root / ".env", {"SUB_DOMAIN"}).get("SUB_DOMAIN")
    page = settings(root / "page.env", {"APP_PORT", "TRUST_PROXY", "REMNAWAVE_PANEL_URL",
                                        "REMNAWAVE_API_TOKEN", "CUSTOM_SUB_PREFIX", "SUBPAGE_CONFIG_UUID"})
    require(main and page.get("APP_PORT") == "3010" and page.get("TRUST_PROXY") == "1",
            "Проверьте SUB_DOMAIN, APP_PORT=3010 и TRUST_PROXY=1.")
    panel = origin(page.get("REMNAWAVE_PANEL_URL", "").rstrip("/").removesuffix("/api"))
    store = origin(core)
    require(main not in (urlsplit(panel).hostname, urlsplit(store).hostname),
            "Для Core и Remnawave нужны адреса вне основного домена выдачи.")
    prefix = page.get("CUSTOM_SUB_PREFIX", "").strip("/")
    require(not prefix or re.fullmatch(r"[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*", prefix),
            "Проверьте префикс подписки.")
    token = page.get("REMNAWAVE_API_TOKEN")
    require(token, "Нужен токен Subscription Page.")
    edge = json.loads(private(edge_file))
    require(isinstance(edge, dict) and set(edge) == {"IP", "Key"} and isinstance(edge["Key"], str)
            and re.fullmatch(r"[!-~]{32,512}", edge["Key"]) and isinstance(edge["IP"], str),
            "Проверьте параметры edge.")
    ip = ipaddress.IPv4Address(edge["IP"])
    require(ip.is_global and not ip.is_multicast, "Нужен публичный IPv4 сервера выдачи.")
    config = {
        "Listen": "0.0.0.0:3011", "Container": True,
        "Backend": panel, "Page": "http://page:3010", "Prefix": prefix,
        "StoreOrigin": store, "SubscriptionPageToken": True,
        "TokenFile": "/opt/edge/page.token", "Registry": "/opt/edge/routes.json",
    }
    return config, edge, token


def caddyfile(base):
    require(base.startswith("{\n") and "on_demand_tls" not in base and "https://{$SUB_DOMAIN}" in base,
            "Неизвестная конфигурация Caddy.")
    return base[:2] + ASK + base[2:] + (KIT / "partners.caddy").read_text()


def write(path, data, mode=0o444, owner=None):
    with path.open("xb") as out:
        out.write(data)
        if owner is not None:
            os.fchown(out.fileno(), owner, owner)
        os.fchmod(out.fileno(), mode)


def check_base(root):
    require(not list(root.glob("*compose.override.y*ml")) and
            not any((root / p).exists() for p in ("compose.yaml", "docker-compose.yml", "docker-compose.yaml")),
            "Нужен один compose.yml без стороннего override.")
    for name in ("compose.yml", "Caddyfile"):
        require((root / name).read_bytes() == (HERE / name).read_bytes(),
                "Нестандартные compose.yml или Caddyfile. Сверьте изменения вручную.")


def snapshot(root, base):
    # Keep one private digest of both sides of the installation. Never print
    # credentials or store a separate fingerprint for the page token.
    parts = {
        "primary": (root, (".env", "page.env", "compose.yml", "Caddyfile")),
        "templates": (KIT, ("compose.override.yaml", "health.cjs", "partners.caddy")),
        "overlay": (base, ("compose.override.yaml", "Caddyfile")),
        "gateway": (base / "gateway", ("axottle", "ca.pem", "health.cjs", "gate.json",
                                       "routes.json", "edge.json", "page.token")),
    }
    state = {}
    for group, (folder, names) in parts.items():
        require(folder.is_dir() and not folder.is_symlink(), "Проверьте каталоги комплекта.")
        if group == "gateway":
            require({p.name for p in folder.iterdir()} == set(names), "Изменился состав файлов шлюза.")
        for name in names:
            path = folder / name
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode), "В комплекте ожидаются обычные файлы.")
            with path.open("rb") as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
            state[group + "/" + name] = (info.st_uid, info.st_gid, info.st_mode, digest)
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


def stage(root, binary, config, edge, token, ca, owner=UID):
    destination = root / ".partner-edge"
    require(not destination.exists() and not destination.is_symlink(),
            "Уже есть .partner-edge. Сохраните действующий комплект перед заменой.")
    check_base(root)
    require(b"BEGIN CERTIFICATE" in ca, "Нужен системный набор корневых сертификатов.")
    with tempfile.TemporaryDirectory(dir=root, prefix=".edge-stage-") as tmp:
        base = Path(tmp)
        gate = base / "gateway"
        gate.mkdir()
        gate.chmod(0o755)
        write(gate / "axottle", binary, 0o555)
        write(gate / "ca.pem", ca)
        write(gate / "health.cjs", (KIT / "health.cjs").read_bytes())
        write(gate / "gate.json", json.dumps(config).encode())
        write(gate / "routes.json", b"{}")
        write(gate / "edge.json", json.dumps(edge).encode(), 0o400, owner)
        write(gate / "page.token", token.encode(), 0o400, owner)
        write(base / "compose.override.yaml", (KIT / "compose.override.yaml").read_bytes())
        write(base / "Caddyfile", caddyfile((root / "Caddyfile").read_text()).encode())
        write(base / "activation.sha256", snapshot(root, base).encode(), 0o400)
        base.rename(destination)


def activate(root):
    override = root / "compose.override.yaml"
    staged = root / ".partner-edge/compose.override.yaml"

    def recheck():
        check_base(root)
        require(snapshot(root, staged.parent) == private(staged.parent / "activation.sha256"),
                "После подготовки изменились файлы. Сверьте настройки и подготовьте комплект заново.")

    def compose(*args, overlay=True):
        cmd = ["docker", "compose", "-f", "compose.yml"]
        if overlay:
            cmd += ["-f", str(staged)]
        subprocess.run(cmd + list(args), cwd=root, check=True, timeout=90, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root"})

    # Keep the working main route in place until the new gateway can see Core and page.
    recheck()
    compose("config", "-q")
    compose("run", "--rm", "--no-deps", "--pull", "never", "--entrypoint", "caddy",
            "caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile")
    start = ("up", "-d", "--no-deps", "--pull", "never", "--wait", "--wait-timeout", "60")
    compose(*start, "--force-recreate", "axottle-domain-gate")
    recheck()
    os.link(staged, override)
    try:
        compose(*start, "caddy")
    except (OSError, subprocess.SubprocessError):
        if override.samefile(staged):
            override.unlink()
        compose(*start, "caddy", overlay=False)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--key", type=Path, default=KEY)
    parser.add_argument("--core")
    parser.add_argument("--edge", type=Path)
    parser.add_argument("--ca", type=Path, default=Path("/etc/ssl/certs/ca-certificates.crt"))
    parser.add_argument("--activate", action="store_true")
    args = parser.parse_args()
    require(sys.platform == "linux" and os.geteuid() == 0 and not ROOT.is_symlink() and
            ROOT.stat().st_uid == 0 and not ROOT.stat().st_mode & 0o077,
            "Нужен Linux, root и закрытый каталог /opt/axottle-subscription с правами 0700.")
    os.umask(0o077)
    if args.archive or args.core or args.edge or not args.activate:
        require(args.archive and args.core and args.edge, "Для подготовки укажите --archive, --core и --edge.")
        binary = verified_binary(args.archive, args.key, platform.machine())
        config, edge, token = inputs(ROOT, args.core, args.edge)
        stage(ROOT, binary, config, edge, token, args.ca.read_bytes())
    if args.activate:
        activate(ROOT)
        print("Шлюз запущен. Проверьте основную выдачу и HTTPS домена партнёра.")
    else:
        print("Комплект подготовлен в .partner-edge. Работающие контейнеры не менялись.")


if __name__ == "__main__":
    try:
        main()
    except json.JSONDecodeError:
        sys.exit("Проверьте JSON конфигурации edge.")
    except SetupError as exc:
        sys.exit(str(exc))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError, tarfile.TarError):
        sys.exit("Не удалось подготовить или запустить шлюз. Проверьте файлы, Compose и состояние контейнеров.")
