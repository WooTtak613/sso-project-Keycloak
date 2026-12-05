"""Install the narrowed, pinned media and proxy builds in a fresh project runtime."""

import os
import shutil
import subprocess
from pathlib import Path
from assets import ROOT, fetch

TOOLS = ROOT / "tools"
HERE = Path(__file__).resolve().parent


def cmd(args, **kwargs):
    subprocess.run([str(x) for x in args], check=True, **kwargs)


def ffmpeg():
    dest = TOOLS / "ffmpeg-9.1"
    if (dest / "bin/ffmpeg").is_file() and (dest / "bin/ffprobe").is_file():
        return
    build = TOOLS / "ffmpeg-build"
    build.mkdir(exist_ok=True)
    archive = build / "ffmpeg-9.1.tar.xz"
    fetch(
        "https://ffmpeg.org/releases/" + archive.name,
        archive,
        "1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433",
    )
    cmd(["tar", "-xf", archive, "-C", build, "--no-same-owner"])
    src = build / "ffmpeg-9.1"
    cmd(
        [
            "./configure",
            "--prefix=" + str(dest),
            "--disable-autodetect",
            "--disable-everything",
            "--disable-network",
            "--disable-doc",
            "--disable-debug",
            "--disable-x86asm",
            "--disable-ffplay",
            "--enable-protocol=file,pipe",
            "--enable-demuxer=wav,mov,mp3,flac,ogg,matroska",
            "--enable-decoder=mp3,mp3float,aac,opus,vorbis,flac,alac,pcm_s16le,pcm_s24le,pcm_s32le,pcm_f32le,pcm_f64le,pcm_u8,pcm_s16be,pcm_s24be",
            "--enable-parser=aac,flac,mpegaudio,opus,vorbis",
            "--enable-filter=aresample,aformat,atrim",
            "--enable-muxer=pcm_s16le",
            "--enable-encoder=pcm_s16le",
        ],
        cwd=src,
    )
    cmd(["make", "-j6"], cwd=src)
    cmd(["make", "install"], cwd=src)


def proxy():
    d = TOOLS / "caddy-secure-build"
    d.mkdir(exist_ok=True)
    archive = d / "go.tar.gz"
    fetch(
        "https://go.dev/dl/go1.27.4.linux-amd64.tar.gz",
        archive,
        "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840",
    )
    if not (d / "go/bin/go").is_file():
        cmd(["tar", "-xf", archive, "-C", d, "--no-same-owner"])
    src = d / "src"
    src.mkdir(exist_ok=True)
    for name in ["main.go", "go.mod", "go.sum"]:
        shutil.copyfile(HERE / "proxy" / name, src / name)
    env = dict(
        os.environ,
        GOPATH=str(d / "gopath"),
        GOCACHE=str(d / "cache"),
        GOTOOLCHAIN="local",
        CGO_ENABLED="0",
        GOMAXPROCS="6",
    )
    go = d / "go/bin/go"
    cmd([go, "mod", "download"], cwd=src, env=env)
    cmd([go, "mod", "verify"], cwd=src, env=env)
    cmd(
        [
            go,
            "build",
            "-mod=readonly",
            "-buildvcs=false",
            "-p",
            "6",
            "-trimpath",
            "-o",
            TOOLS / "caddy-secure",
            ".",
        ],
        env=env,
        cwd=src,
    )
