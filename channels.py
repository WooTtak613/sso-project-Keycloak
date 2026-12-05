"""Private origin sockets for this user's tunnel, applications and Keycloak."""

import os
import stat
from pathlib import Path

import httpx

SOCKETS = Path("/run/user") / str(os.getuid()) / "projectsso"


def private_dir():
    for p in (SOCKETS.parent, SOCKETS):
        if p == SOCKETS:
            p.mkdir(mode=0o700, exist_ok=True)
        s = p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
            raise RuntimeError("프로젝트 소켓 디렉터리 권한을 확인하세요.")
    return SOCKETS


def keycloak_client(**kwargs):
    return httpx.Client(
        transport=httpx.HTTPTransport(uds=str(private_dir() / "kc.sock")),
        trust_env=False,
        **kwargs,
    )
