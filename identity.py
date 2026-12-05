import visits
import hashlib
import secrets
import time
from urllib.parse import urlencode
import httpx
import jwt
import os
import tempfile
import threading
from ipaddress import ip_address
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse
from core import ISSUER, LOCAL, PRIVATE, b64, db, sha
from deployment import DOMAIN
from channels import keycloak_client
from hostnames import ORIGINS, origins, request_origin

IDLE = 1800
MAX_SESSION = 28800
MAX_FLOWS = 256
_attempts = {}
_attempt_lock = threading.Lock()


def limit_starts(req, role):
    peer = req.client.host if req.client else None
    if not peer or peer in ("127.0.0.1", "::1"):
        try:
            peer = str(ip_address(req.headers.get("cf-connecting-ip", "")))
        except ValueError:
            peer = "local"
    key = (role, peer)
    now = time.monotonic()
    with _attempt_lock:
        if len(_attempts) >= 1024:
            for k, (_, until) in list(_attempts.items()):
                if until <= now:
                    del _attempts[k]
        used, until = _attempts.get(key, (0, 0))
        if until <= now:
            used, until = 0, now + 60
        if used >= 15 or (len(_attempts) >= 1024 and key not in _attempts):
            raise HTTPException(
                429, "loginLater", headers={"Retry-After": "60"}
            )
        _attempts[key] = (used + 1, until)


def session_cipher():
    dest = PRIVATE / "session-wrap"
    if not dest.exists():
        with tempfile.NamedTemporaryFile(dir=PRIVATE, delete=False) as f:
            f.write(secrets.token_bytes(32))
        try:
            os.link(f.name, dest)
        except FileExistsError:
            pass
        finally:
            os.unlink(f.name)
    return AESGCM(dest.read_bytes())


def cookie(role, flow=False):
    return "__Host-projectsso-" + role + ("-flow" if flow else "")


def cookie_session(req, role):
    raw = req.cookies.get(cookie(role), "")
    if not raw or len(raw) > 128:
        return None
    now = int(time.time())
    with db() as c:
        row = c.execute(
            "SELECT * FROM sessions WHERE id=? AND role=? AND origin=? AND expires>? AND COALESCE(absolute_exp,expires)>?",
            (
                sha(raw.encode()),
                role,
                request_origin(req, role),
                now,
                now,
            ),
        ).fetchone()
    return row


def extend_idle(c, row, now):
    return c.execute(
        "UPDATE sessions SET expires=MIN(?,COALESCE(absolute_exp,expires)) WHERE id=? AND expires>? AND COALESCE(absolute_exp,expires)>?",
        (now + IDLE, row["id"], now, now),
    ).rowcount


def session(req, role, *, touch=True):
    row = cookie_session(req, role)
    proof = visits.digest(req.headers.get("x-project-tab"))
    if not row or not proof:
        return None
    with db() as c:
        if not c.execute(
            "SELECT 1 FROM tab_grants WHERE session_id=? AND proof=?",
            (row["id"], proof),
        ).fetchone():
            return None
    now = int(time.time())
    if touch and row and row["expires"] < now + IDLE - 60:
        with db(True) as c:
            if not extend_idle(c, row, now):
                return None
    return row


def require(req, role, write=False):
    row = session(req, role)
    if not row:
        raise HTTPException(401, "authRequired")
    if write and (
        req.headers.get("origin") != request_origin(req, role)
        or not secrets.compare_digest(
            req.headers.get("x-csrf-token", "").encode(), row["csrf"].encode()
        )
    ):
        raise HTTPException(403, "badOrigin")
    return row


def start(
    role, origin, previous="", *, lang="en", mode, challenge, parent="", generation=""
):
    if origin not in origins(role):
        raise HTTPException(400, "badHost")
    visits.challenge(challenge)
    if mode not in ("interactive", "join", "reset"):
        visits.fail()
    state = secrets.token_urlsafe(36)
    verifier = secrets.token_urlsafe(48)
    nonce = secrets.token_urlsafe(32)
    with db(True) as c:
        c.execute("DELETE FROM logins WHERE expires<?", (time.time(),))
        if previous and len(previous) <= 128:
            c.execute(
                "DELETE FROM logins WHERE role=? AND id=? AND (SELECT origin FROM login_origins WHERE id=logins.id)=?",
                (role, sha(previous.encode()), origin),
            )
        if (
            c.execute("SELECT count(*) FROM logins WHERE role=?", (role,)).fetchone()[0]
            >= MAX_FLOWS
        ):
            raise HTTPException(
                429,
                "loginBusy",
                headers={"Retry-After": "60"},
            )
        c.execute(
            "INSERT INTO logins(id,role,verifier,nonce,expires) VALUES(?,?,?,?,?)",
            (sha(state.encode()), role, verifier, nonce, int(time.time()) + 300),
        )
        c.execute(
            "INSERT INTO login_origins(id,origin) VALUES(?,?)",
            (sha(state.encode()), origin),
        )
        c.execute(
            "INSERT INTO tab_intents VALUES(?,?,?,?,?)",
            (sha(state.encode()), mode, challenge, parent, generation),
        )
    params = dict(
        client_id="projectsso-" + role,
        redirect_uri=origin + "/callback",
        response_type="code",
        scope="openid email profile",
        state=state,
        nonce=nonce,
        prompt="none" if mode == "join" else "login",
        ui_locales="ko" if lang == "ko" else "en",
        code_challenge=b64(hashlib.sha256(verifier.encode()).digest()),
        code_challenge_method="S256",
    )
    if mode != "join":
        params["kc_idp_hint"] = "google"
    from fastapi.responses import JSONResponse

    out = JSONResponse(
        {"authorize": ISSUER + "/protocol/openid-connect/auth?" + urlencode(params)}
    )
    out.set_cookie(
        cookie(role, True),
        state,
        max_age=300,
        secure=True,
        httponly=True,
        samesite="lax",
    )
    return out


def callback(req: Request, role):
    origin = request_origin(req, role)
    state = req.query_params.get("state", "")
    if not state or not secrets.compare_digest(
        state.encode(), req.cookies.get(cookie(role, True), "").encode()
    ):
        raise HTTPException(400, "loginMismatch")
    with db(True) as c:
        key = sha(state.encode())
        flow = c.execute(
            "SELECT l.*,i.mode,i.challenge,i.parent,i.generation FROM logins l JOIN tab_intents i ON i.flow=l.id JOIN login_origins o ON o.id=l.id WHERE l.id=? AND l.role=? AND o.origin=? AND l.expires>?",
            (key, role, origin, time.time()),
        ).fetchone()
        if flow:
            c.execute("DELETE FROM logins WHERE id=? AND role=?", (key, role))
    if (
        flow
        and flow["mode"] == "join"
        and req.query_params.get("error")
        in {
            "login_required",
            "interaction_required",
            "account_selection_required",
            "consent_required",
        }
    ):
        out = RedirectResponse(origin + "/session/return?signin", 303)
        out.delete_cookie(
            cookie(role, True), secure=True, httponly=True, samesite="lax"
        )
        return out
    if not flow or "error" in req.query_params or not req.query_params.get("code"):
        raise HTTPException(400, "loginExpired")
    client = "projectsso-" + role
    try:
        with keycloak_client(timeout=10) as h:
            resp = h.post(
                LOCAL + "/token",
                data=dict(
                    grant_type="authorization_code",
                    client_id=client,
                    code=req.query_params["code"],
                    redirect_uri=origin + "/callback",
                    code_verifier=flow["verifier"],
                ),
            )
            resp.raise_for_status()
            tokens = resp.json()
            token = tokens["id_token"]
            refresh = tokens["refresh_token"]
            keys = h.get(LOCAL + "/certs")
            keys.raise_for_status()
            kid = jwt.get_unverified_header(token)["kid"]
            jwk = next(
                k
                for k in keys.json()["keys"]
                if k.get("kid") == kid
                and k.get("use") == "sig"
                and k.get("alg") == "RS256"
            )
            claims = jwt.decode(
                token,
                jwt.PyJWK.from_dict(jwk).key,
                algorithms=["RS256"],
                issuer=ISSUER,
                audience=client,
                options={"require": ["exp", "iat", "sub", "sid", "nonce", "azp"]},
            )
        if claims["nonce"] != flow["nonce"] or claims["azp"] != client:
            raise ValueError()
    except (httpx.HTTPError, jwt.PyJWTError, ValueError, KeyError, StopIteration):
        raise HTTPException(400, "badAuth") from None
    if (
        claims.get("idp") != "google"
        or claims.get("email_verified") is not True
        or claims.get("email", "").lower().split("@")[1:] != ["inu.ac.kr"]
    ):
        raise HTTPException(403, "schoolOnly")
    raw = secrets.token_urlsafe(48)
    iv = secrets.token_bytes(12)
    encrypted = iv + session_cipher().encrypt(iv, refresh.encode(), raw.encode())
    with db(True) as c:
        c.execute("DELETE FROM revoked_sids WHERE expires<=?", (time.time(),))
        if c.execute(
            "SELECT 1 FROM revoked_sids WHERE sid=?", (claims["sid"],)
        ).fetchone():
            raise HTTPException(401, "ended")
        if flow["mode"] in ("join", "reset"):
            parent = visits.current(c, flow["parent"])
            if (
                not parent
                or parent["sub"] != claims["sub"]
                or (flow["mode"] == "join" and parent["sid"] != claims["sid"])
            ):
                raise HTTPException(403, "badAuth")
        if flow["mode"] == "reset":
            c.execute(
                "DELETE FROM reset_permits WHERE parent=? OR expires<=?",
                (parent["id"], visits.now()),
            )
            c.execute(
                "INSERT INTO reset_permits VALUES(?,?,?,?)",
                (
                    flow["challenge"],
                    parent["id"],
                    flow["generation"],
                    visits.now() + 180,
                ),
            )
        else:
            c.execute(
                "DELETE FROM sessions WHERE expires<? OR id=?",
                (time.time(), sha(req.cookies.get(cookie(role), "").encode())),
            )
            c.execute(
                "INSERT INTO sessions(id,role,sub,sid,email,csrf,expires,logout_token,absolute_exp,origin) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    sha(raw.encode()),
                    role,
                    claims["sub"],
                    claims["sid"],
                    claims["email"],
                    secrets.token_urlsafe(32),
                    int(time.time()) + 1800,
                    encrypted,
                    int(time.time()) + MAX_SESSION,
                    origin,
                ),
            )
            visits.grant(c, sha(raw.encode()), flow["challenge"])
    out = RedirectResponse(origin + "/session/return", 303)
    if flow["mode"] != "reset":
        out.set_cookie(cookie(role), raw, secure=True, httponly=True, samesite="lax")
    out.delete_cookie(cookie(role, True), secure=True, httponly=True, samesite="lax")
    return out


def logout(req, role):
    s = require(req, role, True)
    home = ORIGINS["home"]
    with db(True) as c:
        c.execute("DELETE FROM sessions WHERE sid=?", (s["sid"],))
        c.execute(
            "INSERT OR REPLACE INTO revoked_sids VALUES(?,?)",
            (s["sid"], int(time.time()) + MAX_SESSION),
        )
    remote_done = False
    if s["logout_token"]:
        blob = s["logout_token"]
        refresh = (
            session_cipher()
            .decrypt(blob[:12], blob[12:], req.cookies[cookie(role)].encode())
            .decode()
        )
        try:
            with keycloak_client(timeout=8) as client:
                remote_done = client.post(
                    LOCAL + "/logout",
                    data={"client_id": "projectsso-" + role, "refresh_token": refresh},
                ).is_success
        except httpx.HTTPError:
            pass
    url = (
        ISSUER
        + "/protocol/openid-connect/logout?"
        + urlencode(
            dict(
                client_id="projectsso-" + role,
                post_logout_redirect_uri=home + "/",
            )
        )
    )
    from fastapi.responses import JSONResponse

    out = JSONResponse({"url": home + "/" if remote_done else url})
    out.delete_cookie(cookie(role), secure=True, httponly=True, samesite="lax")
    # The shared cookie is a change notification. Authentication stays host-only.
    out.set_cookie(
        "__Secure-projectsso-logout",
        secrets.token_hex(12),
        domain=DOMAIN,
        secure=True,
        samesite="strict",
        max_age=MAX_SESSION,
    )
    return out
