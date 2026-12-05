"""Provision a fresh project runtime. The active runtime is never replaced."""

import json
import os
import subprocess
import tempfile
from pathlib import Path
import assets
import native
import shutil
import zipfile

P = Path(__file__).resolve().parents[1]
R = assets.ROOT
T = R / "tools"


def run(args):
    subprocess.run(list(map(str, args)), check=True)


def install():
    if (R / "private/service.db").exists():
        raise SystemExit(
            "This runtime is already installed. Use ./projectsso start or ./projectsso update-av."
        )
    os.umask(0o077)
    R.mkdir(parents=True, exist_ok=True)
    R.chmod(0o700)
    for path in [R, R / "jobs", R / "private"]:
        path.mkdir(exist_ok=True)
        run(["setfacl", "-k", path])
        path.chmod(0o700)
    T.mkdir(exist_ok=True)
    (R / "logs").mkdir(exist_ok=True)
    os.environ["PIP_CACHE_DIR"] = str(R / "pip-cache")
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    wheel = T / "uv-0.13.10-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
    assets.fetch(
        "https://files.pythonhosted.org/packages/8b/99/fad906311e48fce22e4db71ee4c3df29bdb17b29eb36878f52b8dcd79237/"
        + wheel.name,
        wheel,
        "7cc9c41b43d583e34c781fd3446405b06e9c5fa2db468ce2a534d353db6429e5",
    )
    uv = T / "uv/bin/uv"
    uv.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(wheel) as z:
        [exe] = [n for n in z.namelist() if n.endswith("/scripts/uv")]
        with z.open(exe) as src, uv.open("wb") as dst:
            shutil.copyfileobj(src, dst)
    uv.chmod(0o700)
    os.environ.update(
        UV_PYTHON_INSTALL_DIR=str(T / "python"),
        UV_CACHE_DIR=str(T / "uv-cache"),
        UV_NO_CONFIG="true",
    )
    run([uv, "python", "install", "3.12.16", "--no-bin"])
    run(
        [
            T / "python/cpython-3.12.16-linux-x86_64-gnu/bin/python3.12",
            "-m",
            "venv",
            R / "venv-secure",
        ]
    )
    py = R / "venv-secure/bin/python"
    run(
        [
            py,
            "-m",
            "pip",
            "install",
            "--only-binary=:all:",
            "pip==26.3",
            "setuptools==84.2.1",
        ]
    )
    run(
        [
            py,
            "-m",
            "pip",
            "install",
            "-r",
            P / "requirements.txt",
            "--report",
            R / "web-wheels.json",
        ]
    )
    run(
        [
            py,
            "-m",
            "pip",
            "install",
            "torch==2.15.0+cpu",
            "--index-url",
            "https://download.pytorch.org/whl/cpu",
            "--extra-index-url",
            "https://pypi.org/simple",
            "--report",
            R / "cpu-wheels.json",
        ]
    )
    receipts = [
        x
        for x in json.loads((P / "ops/distributions.json").read_text())
        if x["name"] != "caddy"
    ]
    for item in receipts:
        if (T / item["target"]).exists():
            continue
        archive = T / (item["name"] + ".tar.gz")
        assets.fetch(item["source"], archive, item["sha256"])
        with tempfile.TemporaryDirectory(dir=T) as directory:
            run(["tar", "-xf", archive, "--no-same-owner", "-C", directory])
            (Path(directory) / item["target"]).rename(T / item["target"])
    (R / "tools-sources.json").write_text(json.dumps(receipts, indent=2))
    libc = T / "ubuntu/pkg/libc6_2.35-0ubuntu3.18_amd64.deb"
    rec = assets.fetch(
        "https://archive.ubuntu.com/ubuntu/pool/main/g/glibc/" + libc.name,
        libc,
        "cbed4dfa159019c759edae73ece1af67817e163686ad8925a26c90849ba1660a",
    )
    run(["dpkg-deb", "-x", libc, T / "ubuntu/sysroot"])
    (R / "libc-source.json").write_text(json.dumps(rec, indent=2))
    for key, fn in [("clam", assets.clam), ("model", assets.model)]:
        (R / (key + "-sources.json")).write_text(json.dumps(fn(), indent=2))
    native.ffmpeg()
    native.proxy()
    run([py, P / "av.py"])


if __name__ == "__main__":
    install()
