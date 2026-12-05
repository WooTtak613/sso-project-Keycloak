"""Provision verified, project-local model and antivirus assets. Run with system Python."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from urllib.request import urlopen

P = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(P))
from deployment import runtime_dir

ROOT = runtime_dir()
REV = "fb6ce85de12c2c5a509d89114adaf827dd75f49f"
REPO = "Speech-Arena-2025/DF_Arena_1B_V_1"


def fetch(url, path, checksum, git_size=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".partial")
    if not path.exists():
        subprocess.run(
            ["curl", "-fLsS", "--retry", "4", "-o", str(tmp), url], check=True
        )
    src = path if path.exists() else tmp
    h = hashlib.sha1() if git_size is not None else hashlib.sha256()
    sha = hashlib.sha256()
    if git_size is not None:
        h.update(("blob %d\0" % git_size).encode())
    with src.open("rb") as stream:
        for block in iter(lambda: stream.read(4 << 20), b""):
            h.update(block)
            sha.update(block)
    if h.hexdigest() != checksum:
        raise ValueError("checksum mismatch: " + str(path))
    if src == tmp:
        tmp.replace(path)
    return dict(path=str(path), source=url, sha256=sha.hexdigest())


def hf(repo, rev, filename, dest, tree):
    row = next(t for t in tree if t["path"] == filename)
    lfs = row.get("lfs")
    return fetch(
        "https://huggingface.co/" + repo + "/resolve/" + rev + "/" + filename,
        dest,
        lfs["oid"] if lfs else row["oid"],
        None if lfs else row["size"],
    )


def tree(repo, rev):
    return json.load(
        urlopen(
            "https://huggingface.co/api/models/" + repo + "/tree/" + rev, timeout=30
        )
    )


def model():
    rows = tree(REPO, REV)
    receipts = []
    for row in rows:
        f = row["path"]
        if f.endswith((".py", ".json", ".txt", ".md", ".bin")):
            receipts.append(hf(REPO, REV, f, ROOT / "model" / f, rows))
    repo = "facebook/wav2vec2-xls-r-1b"
    rev = "35eaea9a0ed0f97592277d79208e40ab8917d1e3"
    cache = ROOT / "hf/hub/models--facebook--wav2vec2-xls-r-1b"
    receipts.append(
        hf(
            repo,
            rev,
            "config.json",
            cache / "snapshots" / rev / "config.json",
            tree(repo, rev),
        )
    )
    (cache / "refs").mkdir(exist_ok=True)
    (cache / "refs/main").write_text(rev)
    return receipts


def clam():
    name = "clamav-1.5.5.linux.x86_64.deb"
    dest = ROOT / "tools" / name
    rec = fetch(
        "https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/" + name,
        dest,
        "fff17fb1f8917d1ea1308c9736dabe376077458aba000a5dadcce7193a8c538c",
    )
    subprocess.run(["dpkg-deb", "-x", str(dest), str(ROOT / "tools/clam")], check=True)
    return [rec]


if __name__ == "__main__":
    mode = sys.argv[1]
    rec = {"model": model, "clam": clam}[mode]()
    (ROOT / (mode + "-sources.json")).write_text(json.dumps(rec, indent=2))
