import getpass
import os
import subprocess
import tempfile
import time
from core import ROOT

CLAM = ROOT / "tools/clam/usr/local"
DB = ROOT / "av-db"


def avcmd(name):
    system = ROOT / "tools/ubuntu/sysroot/lib/x86_64-linux-gnu"
    return [
        str(system / "ld-linux-x86-64.so.2"),
        "--library-path",
        str(system) + ":" + str(CLAM / "lib"),
        str(CLAM / "bin" / name),
    ]


def update():
    DB.mkdir(mode=0o700, exist_ok=True)
    cfg = DB / "freshclam.conf"
    cfg.write_text(
        "\n".join(
            [
                "DatabaseDirectory " + str(DB),
                "DatabaseOwner " + getpass.getuser(),
                "DatabaseMirror database.clamav.net",
                "CVDCertsDirectory " + str(CLAM / "etc/certs"),
                "ScriptedUpdates yes",
                "",
            ]
        )
    )
    subprocess.run(
        avcmd("freshclam") + ["--config-file=" + str(cfg)],
        check=True,
        timeout=900,
        env={**os.environ, "CVD_CERTS_DIR": str(CLAM / "etc/certs")},
    )

    (DB / "last-update-ok").touch()


def scan(path):
    stamp = DB / "last-update-ok"
    if not stamp.exists() or not 0 <= time.time() - stamp.stat().st_mtime <= 86400:
        raise ValueError("백신 업데이트 확인이 필요합니다.")
    for stem in ["daily", "main", "bytecode"]:
        if not any((DB / (stem + ext)).is_file() for ext in [".cld", ".cvd"]):
            raise ValueError("백신 서명이 준비되지 않았습니다.")
    args = [
        "--database=/signatures",
        "--cvdcertsdir=/clam/etc/certs",
        "--fail-if-cvd-older-than=7",
        "--official-db-only=yes",
        "--alert-exceeds-max=yes",
        "--alert-encrypted=yes",
        "--max-filesize=110M",
        "--max-scansize=300M",
        "--tempdir=/tmp",
        "--no-summary",
        "--infected",
        "/input",
    ]
    libs = ROOT / "tools/ubuntu/sysroot/lib/x86_64-linux-gnu"
    sandbox = [
        "/usr/bin/prlimit",
        "--cpu=100",
        "--as=4294967296",
        "--fsize=314572800",
        "--nofile=128",
        "--core=0",
        "--",
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind",
        "/lib64",
        "/lib64",
        "--ro-bind",
        str(CLAM),
        "/clam",
        "--ro-bind",
        str(libs),
        "/runtime",
        "--ro-bind",
        str(DB),
        "/signatures",
        "--ro-bind",
        str(path),
        "/input",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--",
        "/runtime/ld-linux-x86-64.so.2",
        "--library-path",
        "/runtime:/clam/lib",
        "/clam/bin/clamscan",
    ]
    with tempfile.TemporaryFile(dir=path.parent) as log:
        r = subprocess.run(
            sandbox + args,
            stdout=log,
            stderr=subprocess.STDOUT,
            timeout=120,
            env={"LANG": "C", "CVD_CERTS_DIR": "/clam/etc/certs"},
        )
        log.seek(0)
        output = log.read(65537)
    if r.returncode == 1:
        raise ValueError("악성코드 또는 검사 제한으로 파일을 거부했습니다.")
    if (
        r.returncode
        or len(output) > 65536
        or b"WARNING:" in output
        or b"ERROR:" in output
    ):
        raise ValueError("백신 검사를 완료할 수 없습니다.")


if __name__ == "__main__":
    update()
