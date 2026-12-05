"""Trusted deployment configuration. Never infer an origin from a request."""

import json
import os
import re
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parent
LOCAL_FILE = PROJECT / "site.local.json"
try:
    LOCAL = json.loads(LOCAL_FILE.read_text(encoding="utf-8"))
except FileNotFoundError:
    LOCAL = {}


def runtime_dir():
    path = Path(
        os.environ.get("PROJECTSSO_RUNTIME")
        or LOCAL.get("runtime")
        or (Path.home() / ".local/share/projectsso")
    ).expanduser()
    if not path.is_absolute():
        raise ValueError("PROJECTSSO_RUNTIME must be an absolute directory")
    return path.resolve()


DOMAIN = os.environ.get("PROJECTSSO_SITE_DOMAIN") or LOCAL.get("domain", "sso.test")
if (
    len(DOMAIN) > 253
    or "." not in DOMAIN
    or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in DOMAIN.split(".")
    )
):
    raise ValueError("Set a DNS domain without a scheme, wildcard, port or path")
ORIGINS = {
    role: f"https://{name}.{DOMAIN}"
    for role, name in (("home", "audio"), ("a", "detect"), ("b", "results"))
}
LEGACY = {
    role: f"https://{name}.{DOMAIN}"
    for role, name in (("home", "projectsso"), ("a", "a"), ("b", "b"))
}
LOGIN_HOST = "login." + DOMAIN
LOGIN_ORIGIN = "https://" + LOGIN_HOST
ISSUER = LOGIN_ORIGIN + "/realms/projectsso"


def banner_images():
    files = LOCAL.get("banner")
    if not files or os.environ.get("PROJECTSSO_BRANDING") == "plain":
        return {}
    if set(files) != {"pond", "small_pond"}:
        raise ValueError("Provide both banner sizes")
    output = {}
    for key, name in files.items():
        if not re.fullmatch(r"[a-z0-9-]+\.webp", name):
            raise ValueError("Invalid banner file name")
        if not (PROJECT / "static/lab" / name).is_file():
            raise FileNotFoundError(name)
        output[key] = "/static/lab/" + name
    return output


if __name__ == "__main__" and sys.argv[1:] == ["runtime"]:
    print(runtime_dir())
