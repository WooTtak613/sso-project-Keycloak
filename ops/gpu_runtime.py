"""Install the GPU worker into a separate project venv using official wheels."""

import json
import os
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit
from urllib.request import urlopen

P = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(P))
from deployment import runtime_dir

R = runtime_dir()
GPU = R / "venv-gpu1"
VER = "2.14.1+cu126"
INDEX = "https://download.pytorch.org/whl/cu126/torch/"


class Wheels(HTMLParser):
    url = None

    def handle_starttag(self, tag, attrs):
        link = urljoin(INDEX, dict(attrs).get("href", ""))
        url = urlsplit(link)
        filename = unquote(url.path).split("/")[-1]
        if (
            tag == "a"
            and url.scheme == "https"
            and url.hostname in {"download.pytorch.org", "download-r2.pytorch.org"}
            and filename == f"torch-{VER}-cp312-cp312-manylinux_2_28_x86_64.whl"
            and url.fragment.startswith("sha256=")
            and len(url.fragment) == 71
        ):
            self.url = link


def main():
    if GPU.exists():
        sys.exit("GPU environment already exists.")
    with urlopen(INDEX, timeout=30) as res:
        parser = Wheels()
        parser.feed(res.read().decode())
    if not parser.url:
        sys.exit("Verified CUDA wheel not found.")
    os.umask(0o077)
    cpu = R / "venv-secure"
    subprocess.run([cpu / "bin/python", "-m", "venv", GPU], check=True)
    py = GPU / "bin/python"
    site = Path("lib/python3.12/site-packages")
    # Inherit pinned non-CUDA packages read-only; install CUDA overrides locally.
    (GPU / site / "projectsso-base.pth").write_text(str(cpu / site) + "\n")
    env = dict(
        os.environ,
        PIP_CACHE_DIR=str(R / "pip-cache"),
        PIP_CONFIG_FILE=os.devnull,
        PIP_DISABLE_PIP_VERSION_CHECK="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    for k in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_TRUSTED_HOST"):
        env.pop(k, None)
    subprocess.run(
        [
            py,
            "-m",
            "pip",
            "install",
            "--index-url",
            "https://pypi.org/simple",
            "--retries",
            "3",
            "--timeout",
            "90",
            "--only-binary=:all:",
            "--report",
            str(R / "gpu-wheels.json"),
            parser.url,
        ],
        check=True,
        env=env,
    )
    report = json.loads((R / "gpu-wheels.json").read_text())
    if not all(
        d["download_info"]["archive_info"]["hashes"]["sha256"]
        and urlsplit(d["download_info"]["url"]).hostname
        in {"download.pytorch.org", "download-r2.pytorch.org", "files.pythonhosted.org"}
        for d in report["install"]
    ):
        sys.exit("Unverified GPU package sources.")


if __name__ == "__main__":
    main()
