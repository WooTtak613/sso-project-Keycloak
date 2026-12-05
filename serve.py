import os
import socket
import stat
from contextlib import ExitStack
import uvicorn
from channels import private_dir


def run():
    role = os.environ["PROJECTSSO_ROLE"]
    path = private_dir() / (role + ".sock")
    with ExitStack() as stack:
        local = stack.enter_context(socket.socket())
        local.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        local.bind(("127.0.0.1", {"home": 3002, "a": 3000, "b": 3001}[role]))
        unix = stack.enter_context(socket.socket(socket.AF_UNIX))
        if path.exists():
            if not stat.S_ISSOCK(path.lstat().st_mode):
                raise RuntimeError("예상치 못한 소켓 경로입니다.")
            path.unlink()
        unix.bind(str(path))
        stack.callback(path.unlink, missing_ok=True)
        cfg = uvicorn.Config(
            "app:app",
            proxy_headers=False,
            access_log=False,
            server_header=False,
            limit_concurrency=64,
            timeout_keep_alive=5,
            h11_max_incomplete_event_size=16384,
        )
        uvicorn.Server(cfg).run(sockets=[local, unix])


if __name__ == "__main__":
    run()
