"""The only public application hosts, and the three retired aliases."""

from fastapi import HTTPException

from deployment import ORIGINS, LEGACY


def origins(role):
    return (ORIGINS[role],)


def request_origin(req, role):
    hosts = req.headers.getlist("host")
    if len(hosts) == 1:
        host = hosts[0].lower().removesuffix(":443")
        if host == ORIGINS[role][8:]:
            return ORIGINS[role]
        if host == LEGACY[role][8:]:
            raise HTTPException(410, "이전 주소의 서비스가 종료되었습니다.")
    raise HTTPException(400, "badHost")
