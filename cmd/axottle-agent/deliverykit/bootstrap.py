"""Install the primary Subscription Page role on an unused Linux host."""
import argparse
from contextlib import chdir
import fcntl
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
PROJECT = "axottle-subscription"
SERVICE = "axottle-page-refresh.service"
TIMER = "axottle-page-refresh.timer"
PROBE = "/_axottle_probe_204"
IDENTITY = ("Domain", "Target", "Origin", "Prefix")
COMPOSE = ("docker", "compose", "-f", "compose.yml")


class SetupError(Exception):
    pass


def require(ok, message):
    if not ok:
        raise SetupError(message)


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), "Повтор поля в JSON.")
    return dict(pairs)


def domain(value):
    return (len(value) <= 253 and "." in value and not value.split(".")[-1].isdigit()
            and all(re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in value.split(".")))


def load_config(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        st = os.fstat(source.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
                and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= 16384,
                "Нужен файл настроек root с режимом 0600 до 16 КиБ.")
        cfg = json.load(source, object_pairs_hook=unique)
    require(isinstance(cfg, dict) and set(cfg) == {*IDENTITY, "PanelURL", "Token", "HorizonSHA256"}
            and all(isinstance(v, str) for v in cfg.values()), "Проверьте состав настроек сервера.")
    panel = cfg["PanelURL"].removeprefix("https://")
    require(cfg["PanelURL"].startswith("https://") and domain(panel) and domain(cfg["Domain"])
            and panel != cfg["Domain"], "Нужны домен выдачи и отдельный HTTPS-адрес Remnawave без пути.")
    for name in ("Origin", "Target"):
        ip = ipaddress.IPv4Address(cfg[name])
        require(ip.is_global and not ip.is_multicast and str(ip) == cfg[name], "Нужен публичный IPv4.")
    require(cfg["Origin"] != cfg["Target"], "Адреса серверов должны различаться.")
    require(re.fullmatch(r"[A-Za-z0-9_-]{0,100}", cfg["Prefix"]) and cfg["Prefix"] != PROBE[1:],
            "Проверьте префикс подписки.")
    require(re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,8192}", cfg["Token"]), "Нужен токен Subscription Page.")
    require(re.fullmatch("[a-f0-9]{64}", cfg["HorizonSHA256"]), "Нужна SHA-256 архива «Горизонт».")
    return cfg


def inventory(cfg):
    return {"Role": "target", "Probe": PROBE, **{k: cfg[k] for k in IDENTITY}}


def frontend(archive, expected):
    require(0 < archive.stat().st_size <= 4 << 20, "Проверьте размер архива «Горизонт».")
    data = archive.read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected, "Архив «Горизонт» не соответствует SHA-256.")
    assets = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for item in tar:
            name = item.name
            asset = re.fullmatch(r"assets/(?:horizon-([a-f0-9]{64})\.js|[a-z0-9-]+-([a-f0-9]{64})\.woff2)", name)
            total += item.size
            require(item.isfile() and item.size > 0 and total <= 8 << 20 and len(assets) < 64
                    and name not in assets and (name in ("index.html", "assets/fonts.txt") or asset),
                    "Неверный состав архива «Горизонт».")
            assets[name] = tar.extractfile(item).read()
            if asset:
                require(hashlib.sha256(assets[name]).hexdigest() in asset.groups(),
                        "Не совпадает содержимое файла «Горизонт».")
    index = assets.get("index.html", b"")
    require(b"<%= panelData %>" in index and any(n.endswith(".js") and n.encode() in index for n in assets),
            "Нет шаблона или скрипта страницы подписок.")
    return assets


def command(*args, cwd=None, timeout=15):
    try:
        return subprocess.run(args, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout, check=True,
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root"}).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        # Only the fixed subcommand goes into the journal. Compose output may include credentials.
        raise SetupError("Не выполнена команда " + " ".join(args) + ".") from None


def docker_empty():
    label = "label=com.docker.compose.project=" + PROJECT
    for cmd in (("ps", "-aq"), ("network", "ls", "-q"), ("volume", "ls", "-q")):
        require(not command("docker", *cmd, "--filter", label), "Обнаружен существующий проект Compose.")
    containers = command("docker", "ps", "-a", "--format", "{{.Names}}").splitlines()
    require(b"remnawave-subscription-page" not in containers, "Контейнер страницы уже существует.")
    for kind in ("network", "volume"):
        require(not command("docker", kind, "ls", "-q", "--filter", "name=" + PROJECT + "_"),
                "Уже существуют сеть или тома проекта Compose.")


def report(root, cfg):
    # Use exactly the same observations as the panel's restricted target command.
    check = runpy.run_path(str(HERE / "control.py"))["target"]
    with chdir(root):
        state = check(inventory(cfg), "check")
    require(state.get("Installed") and state.get("Synced") and state.get("Pages", 0) > 0,
            "Служба не подтвердила загрузку страниц Remnawave.")
    # Caddy can still be waiting for HTTP-01 on a host to which DNS has not yet moved.
    return {**{k: cfg[k] for k in IDENTITY}, **state}


def install(cfg, assets, base=Path("/")):
    root = base / "opt" / PROJECT
    state = base / "var/lib/axottle-page-refresh"
    lib = base / "usr/local/lib/axottle-page-refresh"
    units = base / "etc/systemd/system"
    dirs = {root: 0o700, root / "horizon": 0o755, root / "horizon/assets": 0o755,
            lib: 0o755, state: 0o700}
    env = f"SUB_DOMAIN={cfg['Domain']}\nSUB_ORIGIN={cfg['Origin']}\nSUB_PROBE={PROBE}\n"
    page = ("APP_PORT=3010\nTRUST_PROXY=1\n" f"REMNAWAVE_PANEL_URL={cfg['PanelURL']}\n"
            f"REMNAWAVE_API_TOKEN={cfg['Token']}\n")
    if cfg["Prefix"]:
        page += f"CUSTOM_SUB_PREFIX={cfg['Prefix']}\n"
    files = {
        root / ".env": (env.encode(), 0o600),
        root / "page.env": (page.encode(), 0o600),
        base / "etc/axottle-subscription.json": (json.dumps(inventory(cfg)).encode(), 0o600),
        lib.parent / "axottle-subscription.py": ((HERE / "control.py").read_bytes(), 0o755),
    }
    for folder, names in ((root, ("compose.yml", "Caddyfile", "snapshot.cjs")),
                          (lib, ("refresh.py", "snapshot.cjs")), (units, (SERVICE, TIMER))):
        for name in names:
            files[folder / name] = ((HERE / name).read_bytes(), 0o644)
    for name, data in assets.items():
        files[root / "horizon" / name] = (data, 0o644)

    def verify():
        for path, mode in dirs.items():
            info = path.lstat()
            require(info.st_uid == os.geteuid() and info.st_mode == stat.S_IFDIR | mode,
                    "Изменился каталог установки. Сверьте его вручную.")
        for path, (data, mode) in files.items():
            info = path.lstat()
            require(info.st_uid == os.geteuid() and info.st_mode == stat.S_IFREG | mode
                    and info.st_size == len(data) and path.read_bytes() == data,
                    "Установленные файлы отличаются. Автоматическая замена отключена.")

    for folder in {p.parent for p in (*dirs, *files)} - dirs.keys():
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                "Проверьте владельца и права системных каталогов.")
    require(command("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
            == b"unix:///var/run/docker.sock", "Требуется локальный Docker Engine.")
    if os.path.lexists(root):
        verify()
        return report(root, cfg)
    require(not any(os.path.lexists(p) for p in (*dirs, *files)),
            "Уже есть файлы сервера выдачи. Автоматическая замена отключена.")
    for unit in (SERVICE, TIMER):
        require(command("systemctl", "show", "-p", "LoadState", "--value", unit) == b"not-found",
                "Уже существует служба или таймер обновления страниц.")
    docker_empty()

    created = []
    loaded = started = refreshing = enabling = False
    try:
        for path, mode in dirs.items():
            path.mkdir(mode=mode)
            created.append(path)
            path.chmod(mode)
        for path, (data, mode) in files.items():
            with path.open("xb") as out:
                created.append(path)
                out.write(data)
                os.fchmod(out.fileno(), mode)

        command(*COMPOSE, "config", "-q", cwd=root)
        command(*COMPOSE, "pull", "--policy", "missing", cwd=root, timeout=180)
        verify()
        docker_empty()
        started = True
        command(*COMPOSE, "up", "-d", "--pull", "never", "--wait", "--wait-timeout", "75",
                cwd=root, timeout=100)
        loaded = True
        command("systemctl", "daemon-reload")
        refreshing = True
        command("systemctl", "start", SERVICE, timeout=150)
        enabling = True
        command("systemctl", "enable", "--now", TIMER, timeout=30)
        command("systemctl", "is-enabled", "--quiet", TIMER)
        return report(root, cfg)
    except BaseException:
        try:
            if enabling:
                command("systemctl", "disable", "--now", TIMER)
            if refreshing:
                command("systemctl", "stop", SERVICE)
            if started:
                verify()
                command(*COMPOSE, "down", "--volumes", cwd=root, timeout=60)
            if refreshing:
                for name in ("lock", "loaded", "attempt", "loaded.tmp", "attempt.tmp"):
                    (state / name).unlink(missing_ok=True)
            for path in reversed(created):
                if path in dirs:
                    path.rmdir()
                else:
                    path.unlink()
            if loaded:
                command("systemctl", "daemon-reload")
        except (OSError, SetupError):
            raise SetupError("Не удалось завершить откат. Проверьте проект Compose и таймер вручную.") from None
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--horizon", type=Path, required=True)
    args = parser.parse_args()
    require(sys.platform == "linux" and os.geteuid() == 0, "Нужен Linux и запуск от root.")
    os.umask(0o077)
    cfg = load_config(args.config)
    assets = frontend(args.horizon, cfg["HorizonSHA256"])
    with open("/run/axottle-subscription.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print(json.dumps(install(cfg, assets)))


if __name__ == "__main__":
    try:
        main()
    except SetupError as exc:
        sys.exit(str(exc))
    except BlockingIOError:
        sys.exit("Уже выполняется другая операция.")
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError):
        sys.exit("Проверьте комплект, настройки сервера и состояние служб.")
