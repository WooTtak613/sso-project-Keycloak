import json
import os
import secrets
import time
import uuid
import unicodedata
import anyio
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import (
    HTMLResponse,
    RedirectResponse,
    Response,
)
from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import languages
from fastapi.staticfiles import StaticFiles
from hostnames import origins, request_origin
from presentation import render, PUBLIC_IMAGES
import admission
import visits
import keyring
from urllib.parse import parse_qs
from deployment import DOMAIN, LOGIN_ORIGIN
from hostnames import ORIGINS
from presentation import workspace
from starlette.middleware.trustedhost import TrustedHostMiddleware
import identity
from core import (
    CHUNK,
    JOBS,
    MAX_FILE,
    PRIVATE,
    PROJECT,
    TYPES,
    db,
    discard,
    init,
    purge,
    StorageBudget,
)
from worker import Worker, decrypt_chunk, seal

role = os.environ["PROJECTSSO_ROLE"]
worker = Worker() if role == "a" else None


@asynccontextmanager
async def lifespan(app):
    init()
    if worker:
        worker.start()
    try:
        yield
    finally:
        if worker:
            worker.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=[url[8:] for url in origins(role)],
    www_redirect=False,
)
app.mount("/static", StaticFiles(directory=PROJECT / "static"), name="static")


@app.middleware("http")
async def headers(req, call):
    try:
        origin = request_origin(req, role)
    except HTTPException as exc:
        return Response(
            status_code=exc.status_code, headers={"Cache-Control": "no-store"}
        )
    if req.headers.get("x-forwarded-proto", "").lower() == "http":
        out = (
            RedirectResponse(origin + "/", 308)
            if req.method in {"GET", "HEAD"}
            else Response(status_code=403)
        )
    else:
        out = await call(req)
    allowed = " ".join(ORIGINS.values())
    frame_parents = (
        allowed
        if req.url.path in ("/session/bridge", "/session/return", "/callback")
        else "'none'"
    )
    out.headers.update(
        {
            "Cache-Control": (
                "public, max-age=31536000, immutable"
                if req.url.path in PUBLIC_IMAGES
                and req.method in {"GET", "HEAD"}
                and out.status_code in {200, 206, 304}
                else "no-store"
            ),
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": f"default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; media-src blob:; frame-src 'self' {ORIGINS['home']} {LOGIN_ORIGIN}; frame-ancestors {frame_parents}; base-uri 'none'; form-action 'self' {allowed}",
        }
    )
    return out


async def body(req, cap):
    value = bytearray()
    length = req.headers.get("content-length")
    if length is not None and (
        not length.isascii()
        or not length.isdecimal()
        or len(length) > 10
        or int(length) > cap
    ):
        raise HTTPException(413, "bodyLimit")
    try:
        with anyio.fail_after(60):
            async for part in req.stream():
                if len(value) + len(part) > cap:
                    raise HTTPException(413, "bodyLimit")
                value.extend(part)
    except TimeoutError:
        raise HTTPException(408, "timeout") from None
    return bytes(value)


async def payload(req):
    try:
        d = json.loads(await body(req, 16384))
        if not isinstance(d, dict):
            raise ValueError()
        return d
    except (ValueError, UnicodeError, RecursionError):
        raise HTTPException(400, "badRequest") from None


def owned(c, id, user):
    row = c.execute(
        "SELECT * FROM jobs WHERE id=? AND sub=?", (id, user["sub"])
    ).fetchone()
    if not row:
        raise HTTPException(404, "notFound")
    return row


@app.get("/", response_class=HTMLResponse)
def page(req: Request):
    lang = languages.preference(req)
    offer = None
    if (
        req.headers.get("sec-fetch-mode") == "navigate"
        and req.headers.get("sec-fetch-dest") == "document"
        and req.headers.get("sec-purpose") != "prefetch"
    ):
        existing = identity.cookie_session(req, role)
        if existing:
            with db(True) as c:
                offer = visits.new_document(c, existing["id"], role)
    out = HTMLResponse(
        render(role, lang, document=offer[0] if offer else ""),
        headers={"Content-Language": lang},
    )
    if offer:
        out.set_cookie(
            offer[1],
            visits.digest(offer[0]),
            max_age=30,
            path="/",
            secure=True,
            samesite="strict",
        )
    return out


@app.post("/language/{choice}")
def language(req: Request, choice: str):
    origin = req.headers.get("origin")
    if origin != request_origin(req, role) and not (
        origin in (None, "null") and req.headers.get("sec-fetch-site") == "same-origin"
    ):
        raise HTTPException(403, "badOrigin")
    if choice not in {"en", "ko"}:
        raise HTTPException(400, "badLanguage")
    out = (
        Response(status_code=204)
        if "application/json" in req.headers.get("accept", "")
        else RedirectResponse("/", 303)
    )
    # This carries only the preferred interface language and grants no access.
    out.set_cookie(
        languages.COOKIE,
        choice,
        max_age=31536000,
        domain=DOMAIN,
        path="/",
        secure=True,
        httponly=False,
        samesite="lax",
    )
    return out


@app.exception_handler(StarletteHTTPException)
async def localized_error(req, exc):
    lang = languages.preference(req)
    key, args = languages.request_error(exc.detail)
    return JSONResponse(
        {
            "detail": languages.message(key, lang, args),
            "message_key": key,
            "message_args": args,
        },
        status_code=exc.status_code,
        headers={**(exc.headers or {}), "Content-Language": lang},
    )


@app.exception_handler(RequestValidationError)
async def invalid_request(req, exc):
    return await localized_error(req, HTTPException(422, "badRequest"))


@app.get("/client-origins.js")
def client_origins():
    # Only public addresses from trusted deployment settings are sent to the browser.
    return Response("export const hosts = Object.freeze(" + json.dumps(ORIGINS) + ");",
                    media_type="application/javascript")


@app.get("/login")
def login(req: Request):
    return page(req)


@app.get("/session/content")
def content(req: Request):
    identity.require(req, role)
    return HTMLResponse(workspace(role, languages.preference(req)))


@app.get("/session/bridge")
def bridge():
    if role != "home":
        raise HTTPException(404)
    return HTMLResponse(
        '<!doctype html><meta charset="utf-8"><script type="module" src="/static/bridge.js"></script>'
    )


@app.get("/session/return")
def returned(req: Request):
    return HTMLResponse(
        '<!doctype html><meta charset="utf-8"><title>IMPRESS Lab</title><p>'
        + languages.message("returnTab", languages.preference(req))
        + '</p><script type="module" src="/static/returned.js"></script>'
    )


@app.post("/session/ticket")
async def ticket(req: Request):
    user = identity.require(req, role, True)
    args = await payload(req)
    phase = (
        "nav"
        if args.get("challenge") is None
        else "peer:" + visits.challenge(args["challenge"])
    )
    with db(True) as c:
        if not visits.current(c, user["id"]):
            visits.fail()
        return {"ticket": visits.mint(c, user["id"], args.get("target"), phase)}


@app.post("/session/open")
async def opening(req: Request):
    source_origin = req.headers.get("origin")
    # A cross-origin form with Referrer-Policy: no-referrer sends Origin: null.
    # Only a same-site document navigation may use the one-use, target-bound POST ticket.
    private_nav = (
        source_origin == "null"
        and req.headers.get("sec-fetch-site") == "same-site"
        and req.headers.get("sec-fetch-mode") == "navigate"
        and req.headers.get("sec-fetch-dest") == "document"
    )
    if source_origin not in ORIGINS.values() and not private_nav:
        visits.fail()
    try:
        token = parse_qs((await body(req, 200)).decode("ascii"), max_num_fields=1)[
            "ticket"
        ][0]
    except (UnicodeError, ValueError, KeyError):
        visits.fail()
    with db(True) as c:
        try:
            source = visits.take(c, token, role, "nav")
        except HTTPException as exc:
            if (
                exc.status_code == 401
                and req.headers.get("sec-fetch-mode") == "navigate"
            ):
                return RedirectResponse("/", 303)
            raise
        if not private_nav and ORIGINS[source["role"]] != source_origin:
            visits.fail()
        handoff = visits.mint(c, source["id"], role, "handoff")
    lang = languages.preference(req)
    return HTMLResponse(
        render(role, lang, ticket=handoff), headers={"Content-Language": lang}
    )


@app.post("/session/start")
async def start_visit(req: Request):
    if req.headers.get("origin") != ORIGINS[role]:
        visits.fail()
    args = await payload(req)
    ch = visits.challenge(args.get("challenge"))
    mode = args.get("mode")
    parent = generation = ""
    if mode == "reload":
        existing = identity.cookie_session(req, role)
        with db(True) as c:
            visits.resume(
                c, existing, role, req.cookies.get(identity.cookie(role), ""), args, ch
            )
            return signed_view(c, req, existing, ch, active=True)
    if mode == "join":
        existing = identity.cookie_session(req, role)
        phase = "peer:" + ch if args.get("peer") else "handoff"
        with db(True) as c:
            src = visits.take(c, args.get("ticket"), role, phase)
            parent = src["id"]
            if (
                existing
                and existing["sid"] == src["sid"]
                and existing["sub"] == src["sub"]
                and visits.current(c, existing["id"])
            ):
                visits.grant(c, existing["id"], ch)
                return signed_view(c, req, existing, ch, active=True)
    elif mode == "reset" and role == "b":
        user = identity.require(req, role, True)
        with db() as c:
            generation = keyring.matches(c, user, args.get("version"))["version"]
        parent = user["id"]
    elif mode != "interactive":
        visits.fail()
    identity.limit_starts(req, role)
    return identity.start(
        role,
        ORIGINS[role],
        req.cookies.get(identity.cookie(role, True), ""),
        lang=languages.preference(req),
        mode=mode,
        challenge=ch,
        parent=parent,
        generation=generation,
    )


@app.get("/callback")
def callback(req: Request):
    return identity.callback(req, role)


@app.post("/logout")
def logout(req: Request):
    return identity.logout(req, role)


def public_user(c, s):
    version = None
    if role == "b":
        key = keyring.stored(c, s["sub"])
        if key:
            version = keyring.version(json.loads(key["pub"]))
    return {
        "email": s["email"],
        "sub": s["sub"],
        "csrf": s["csrf"],
        "key_version": version,
    }


def signed_view(c, req, s, grant_id, *, active=False):
    now = int(time.time())
    if active and s["expires"] < now + identity.IDLE - 60:
        if not identity.extend_idle(c, s, now):
            raise HTTPException(401, "authRequired")
    lang = languages.preference(req)
    return {
        "ready": True,
        "user": public_user(c, s),
        "html": workspace(role, lang) if role != "home" else None,
        "lang": lang,
        "reload_key": visits.reload_key(
            req.cookies[identity.cookie(role)], role, grant_id
        ).hex(),
    }


@app.get("/session/view")
def view(req: Request):
    s = identity.session(req, role, touch=False)
    if not s:
        return {"ready": False}
    with db() as c:
        return signed_view(c, req, s, visits.digest(req.headers.get("x-project-tab")))


@app.get("/api/me")
def me(req: Request, passive: bool = False):
    s = identity.session(req, role, touch=not passive)
    if not s:
        return {"role": role, "user": None}
    with db() as c:
        return {"role": role, "user": public_user(c, s)}


if role == "a":
    budget = StorageBudget()

    @app.post("/api/uploads", status_code=201)
    async def begin(req: Request):
        user = identity.require(req, role, True)
        d = await payload(req)
        name = d.get("name")
        size = d.get("size")
        if (
            not isinstance(name, str)
            or not 1 <= len(name) <= 180
            or "." not in name
            or any(unicodedata.category(x).startswith("C") or x in "/\\" for x in name)
            or name.rpartition(".")[2].lower() not in TYPES
        ):
            raise HTTPException(400, "badFilename")
        if type(size) is not int or not 0 < size <= MAX_FILE:
            raise HTTPException(413, "maxFile")
        return await anyio.to_thread.run_sync(admit, user, name, size)

    def admit(user, name, size):
        with budget.lock:
            budget.refresh()
            return reserve_upload(user, name, size)

    def reserve_upload(user, name, size):
        with db(True) as c:
            if not c.execute(
                "SELECT 1 FROM users WHERE sub=?", (user["sub"],)
            ).fetchone():
                raise HTTPException(409, "keyFirst")
            now = int(time.time())
            admission.check(c, user["sub"], now)
            pending = c.execute(
                "SELECT COUNT(*),COUNT(CASE WHEN sub=? THEN 1 END) FROM jobs WHERE state IN ('uploading','queued','processing')",
                (user["sub"],),
            ).fetchone()
            if pending[0] >= 32 or pending[1] >= 2:
                raise HTTPException(
                    429,
                    "busy",
                    headers={"Retry-After": "15"},
                )
            reserve = size + 64_000_000
            if not budget.allows(c, reserve):
                raise HTTPException(507, "diskFull")
            id = uuid.uuid4().hex
            admission.accepted(c, user["sub"], now)
            (JOBS / id).mkdir(mode=0o700)
            c.execute(
                "INSERT INTO jobs(id,sub,name,size,created,updated,state,reserved) VALUES(?,?,?,?,?,?,'uploading',?)",
                (id, user["sub"], name, size, now, now, reserve),
            )
            worker.keys[id] = secrets.token_bytes(32)
        budget.upper += reserve
        return {"id": id, "chunk": CHUNK}

    @app.put("/api/uploads/{id}/{index}")
    async def put(req: Request, id: str, index: int):
        user = identity.require(req, role, True)
        with db() as c:
            owned(c, id, user)
        chunk = await body(req, CHUNK)
        with db(True) as c:
            row = owned(c, id, user)
            if (
                row["state"] != "uploading"
                or id not in worker.keys
                or not 0 <= index <= (row["size"] - 1) // CHUNK
                or index > row["chunks"]
            ):
                raise HTTPException(409, "uploadState")
            if len(chunk) != min(CHUNK, row["size"] - index * CHUNK):
                raise HTTPException(400, "chunkSize")
            key = worker.keys[id]
            if index < row["chunks"]:
                if decrypt_chunk(key, id, index) != chunk:
                    raise HTTPException(409, "chunkMismatch")
            else:
                seal(key, id, index, chunk)
                c.execute(
                    "UPDATE jobs SET chunks=chunks+1,updated=? WHERE id=?",
                    (int(time.time()), id),
                )
        return {"received": index}

    @app.post("/api/uploads/{id}/finish", status_code=202)
    def finish(req: Request, id: str):
        user = identity.require(req, role, True)
        with db(True) as c:
            row = owned(c, id, user)
            if (
                row["state"] == "uploading"
                and row["chunks"] == (row["size"] + CHUNK - 1) // CHUNK
            ):
                c.execute(
                    "UPDATE jobs SET state='queued',updated=? WHERE id=?",
                    (int(time.time()), id),
                )
            elif row["state"] not in ("queued", "processing", "done"):
                raise HTTPException(409, "unfinished")
        worker.wake.set()
        return {"id": id}


if role == "b":

    @app.get("/api/key")
    def get_key(req: Request):
        user = identity.require(req, role)
        with db() as c:
            return keyring.state(c, user["sub"])

    @app.post("/api/key", status_code=201)
    async def set_key(req: Request):
        user = identity.require(req, role, True)
        d = await payload(req)
        if set(d) != {"pub"}:
            raise HTTPException(400, "badKey")
        pub = keyring.normalize(d["pub"])
        with db(True) as c:
            if keyring.stored(c, user["sub"]):
                raise HTTPException(409, "keyExists")
            c.execute(
                "INSERT INTO users(sub,pub,backup) VALUES(?,?,'')",
                (user["sub"], json.dumps(pub)),
            )
        return {"version": keyring.version(pub)}

    @app.post("/api/key/legacy")
    async def export_legacy(req: Request):
        user = identity.require(req, role, True)
        d = await payload(req)
        with db(True) as c:
            record = keyring.matches(c, user, d.get("version"))
            if not record["legacy"]:
                raise HTTPException(409, "keyChanged")
            if d.get("action") == "export":
                return keyring.export_old(c, user, record)
            if d.get("action") == "confirmed":
                keyring.finish_export(c, user, record, d.get("proof"))
                return {"migrated": True}
        raise HTTPException(400)

    @app.post("/api/key/reauth-status")
    async def reset_status(req: Request):
        user = identity.require(req, role, True)
        d = await payload(req)
        with db() as c:
            return {
                "ready": bool(
                    c.execute(
                        "SELECT 1 FROM reset_permits WHERE proof=? AND parent=? AND expires>?",
                        (visits.digest(d.get("permit")), user["id"], visits.now()),
                    ).fetchone()
                )
            }

    @app.post("/api/key/reset")
    async def reset(req: Request):
        return keyring.rotate(identity.require(req, role, True), await payload(req))

    @app.get("/api/results")
    def results(req: Request):
        user = identity.require(req, role)
        with db() as c:
            rows = c.execute(
                "SELECT id,name,created,state,error,report,sig,audio_removed FROM jobs WHERE sub=? AND state!='discarded' ORDER BY seq DESC",
                (user["sub"],),
            ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            if item["error"]:
                item["error_key"] = languages.job_error(item["error"])
                item["error"] = languages.message(
                    item["error_key"], languages.preference(req)
                )
            items.append(item)
        return {
            "signing_key": (PRIVATE / "signing.public").read_text(),
            "results": items,
        }

    @app.get("/api/results/{id}/audio")
    def audio(req: Request, id: str):
        user = identity.require(req, role)
        with db() as c:
            r = owned(c, id, user)
            if r["state"] != "done" or r["audio_removed"]:
                raise HTTPException(404)
            row = c.execute(
                "SELECT ciphertext FROM stored_audio WHERE job_id=?", (id,)
            ).fetchone()
            if not row:
                raise HTTPException(404)
        return Response(row[0], media_type="application/octet-stream")

    @app.delete("/api/results/{id}")
    def delete(req: Request, id: str):
        user = identity.require(req, role, True)
        with db(True) as c:
            r = owned(c, id, user)
            if r["state"] not in ("done", "failed"):
                raise HTTPException(409, "inProgress")
            discard(c, r)
        purge()
        return Response(status_code=204)
