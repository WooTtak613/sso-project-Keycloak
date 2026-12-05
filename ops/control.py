import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path
import httpx

P = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(P))
from deployment import LOGIN_HOST, LOGIN_ORIGIN, ISSUER
from core import ROOT, PRIVATE, ORIGINS, init  # noqa: E402
from realm import admin_session, configure, realm  # noqa: E402
from channels import private_dir  # noqa: E402

TOOLS = ROOT / "tools"
KC = TOOLS / "keycloak-26.8.2"
PARTS = {"kc": 8080, "proxy": 8088, "a": 3000, "b": 3001, "home": 3002}


def unit(name):
    return "projectsso-" + name + ".service"


def call(args, **kwargs):
    return subprocess.run(args, **kwargs)


def active(name):
    return (
        call(["systemctl", "--user", "is-active", "--quiet", unit(name)]).returncode
        == 0
    )


def launch(part):
    os.umask(0o077)
    sockets = private_dir()
    env = dict(os.environ)
    env.update(
        PYTHONDONTWRITEBYTECODE="1",
        OPENBLAS_NUM_THREADS="1",
        OMP_NUM_THREADS="4",
        CUDA_VISIBLE_DEVICES="",
    )
    env.pop("PROJECTSSO_GPU_UUID", None)
    if part == "kc":
        admin = PRIVATE / "kc-bootstrap"
        if not admin.exists():
            with admin.open("x") as f:
                f.write(secrets.token_urlsafe(48))
        folder = KC / "data/import"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "projectsso-realm.json").write_text(
            json.dumps(realm(), ensure_ascii=False)
        )
        env.update(
            QUARKUS_HTTP_DOMAIN_SOCKET_ENABLED="true",
            QUARKUS_HTTP_DOMAIN_SOCKET=str(sockets / "kc.sock"),
            QUARKUS_VERTX_PREFER_NATIVE_TRANSPORT="true",
            JAVA_HOME=str(TOOLS / "jdk-25.0.5+8"),
            KC_HTTP_HOST="127.0.0.1",
            KC_HTTP_PORT="8080",
            KC_HTTP_ENABLED="true",
            KC_HOSTNAME=LOGIN_ORIGIN,
            KC_PROXY_HEADERS="xforwarded",
            KC_DB="dev-file",
            KC_HTTP_MANAGEMENT_HOST="127.0.0.1",
            KC_CACHE="local",
            KC_TRACING_ENABLED="false",
            KC_HTTP_MAX_QUEUED_REQUESTS="64",
            JAVA_OPTS_APPEND="-Xms128m -Xmx768m -XX:ActiveProcessorCount=2 -Djdk.serialFilter=!com.google.common.collect.CompactHash*;!com.google.common.collect.MapMakerInternalMap*",
            KC_LOG_LEVEL="warn",
            KC_HTTP_ACCESS_LOG_ENABLED="false",
        )
        if not (KC / "data/h2/keycloakdb.mv.db").is_file():
            env.update(
                KC_BOOTSTRAP_ADMIN_USERNAME="projectsso-admin",
                KC_BOOTSTRAP_ADMIN_PASSWORD=admin.read_text(),
            )
        args = [str(KC / "bin/kc.sh"), "start", "--import-realm"]
    elif part == "proxy":
        env.update(
            PROJECTSSO_SOCKETS=str(sockets),
            PROJECTSSO_LOGIN_HOST=LOGIN_HOST,
            XDG_DATA_HOME=str(PRIVATE / "caddy-data"),
            XDG_CONFIG_HOME=str(PRIVATE / "caddy-config"),
        )
        args = [
            str(TOOLS / "caddy-secure"),
            "run",
            "--config",
            str(P / "ops/Caddyfile"),
            "--adapter",
            "caddyfile",
        ]
    else:
        env["PROJECTSSO_ROLE"] = part
        exe = ROOT / "venv-secure/bin/python"
        device = ROOT / "gpu1-device"
        if part == "a" and device.is_file():
            uuid = device.read_text().strip()
            env.update(
                PROJECTSSO_GPU_UUID=uuid,
                CUDA_VISIBLE_DEVICES=uuid,
                CUDA_DEVICE_ORDER="PCI_BUS_ID",
            )
            exe = ROOT / "venv-gpu1/bin/python"
        args = [str(exe), "-B", str(P / "serve.py")]
    os.chdir(P)
    os.execve(args[0], args, env)


def test_ready(part):
    if part == "kc":
        path = "/realms/projectsso/.well-known/openid-configuration"
        host = LOGIN_HOST
    elif part == "proxy":
        path = "/realms/projectsso/.well-known/openid-configuration"
        host = LOGIN_HOST
    else:
        path = "/api/me"
        host = ORIGINS[part].split("//")[1]
    try:
        with httpx.Client(
            transport=httpx.HTTPTransport(uds=str(private_dir() / (part + ".sock"))),
            trust_env=False,
            timeout=2,
        ) as c:
            r = c.get(
                "http://127.0.0.1:" + str(PARTS[part]) + path, headers={"Host": host}
            )
        return r.status_code == 200 and (
            r.json().get("issuer") == ISSUER
            if part in ("kc", "proxy")
            else r.json() == {"role": part, "user": None}
        )
    except (httpx.HTTPError, ValueError):
        return False


def start():
    init()
    for name, port in PARTS.items():
        if not active(name):
            with socket.socket() as s:
                try:
                    s.bind(("127.0.0.1", port))
                except OSError:
                    raise SystemExit(f"Port {port} is already in use.")
    for name in PARTS:
        if not active(name):
            call(
                [
                    "systemd-run",
                    "--user",
                    "--collect",
                    "--unit",
                    unit(name),
                    "--property=Restart=on-failure",
                    "--property=RestartSec=4",
                    "--property=UMask=0077",
                    "--property=LimitCORE=0",
                    str(ROOT / "venv-secure/bin/python"),
                    "-B",
                    str(Path(__file__).resolve()),
                    "_run",
                    name,
                ],
                check=True,
            )
        for _ in range(
            240
            if name == "a" and (ROOT / "gpu1-device").is_file()
            else 120
            if name == "kc"
            else 30
        ):
            if test_ready(name):
                break
            time.sleep(1)
        else:
            raise SystemExit(f"Service {name} did not become ready.")
    timer = "projectsso-av-refresh.timer"
    if call(["systemctl", "--user", "is-active", "--quiet", timer]).returncode:
        call(
            [
                "systemd-run",
                "--user",
                "--collect",
                "--unit",
                "projectsso-av-refresh",
                "--on-active=2m",
                "--on-unit-active=8h",
                "--property=UMask=0077",
                str(ROOT / "venv-secure/bin/python"),
                "-B",
                str(P / "av.py"),
            ],
            check=True,
        )
    print("All five local services are ready.")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "_run" and sys.argv[2] in PARTS:
        launch(sys.argv[2])
    elif cmd == "start":
        start()
    elif cmd == "stop":
        for u in [
            "projectsso-av-refresh.timer",
            "projectsso-av-refresh.service",
            *[unit(n) for n in reversed(PARTS)],
        ]:
            if call(["systemctl", "--user", "is-active", "--quiet", u]).returncode == 0:
                call(["systemctl", "--user", "stop", u], check=True)
    elif cmd == "status":
        for n in PARTS:
            print(
                n,
                PARTS[n],
                "Ready" if active(n) and test_ready(n) else "Stopped or starting",
            )
    elif cmd in ("check-public", "security-status"):
        from site_health import show

        show(cmd)
    elif cmd == "prepare-hosts":
        from site_hosts import configure as configure_hosts

        configure_hosts()
    elif cmd == "google-config":
        configure()
    elif cmd == "google-only":
        from google_only import install

        with admin_session() as client:
            install(client, "projectsso")
        print("Google is now the only sign-in provider.")
    elif cmd == "update-av":
        from av import update

        update()
    elif cmd == "verify-report" and len(sys.argv) == 3:
        from verify_report import verify

        verify(sys.argv[2])
    else:
        raise SystemExit(
            "start | stop | status | check-public | security-status | prepare-hosts | google-config | google-only | update-av | verify-report FILE"
        )


if __name__ == "__main__":
    main()
