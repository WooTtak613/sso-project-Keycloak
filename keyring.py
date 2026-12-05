"""Public media keys, authenticated legacy export and owner-initiated rotation."""

import json
import time
import secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from core import b64
from fastapi import HTTPException
from core import canonical, db, sha
from worker import public_key
import visits


def normalize(jwk):
    try:
        public_key(jwk)
        return {k: jwk[k] for k in ("kty", "n", "e")}
    except (ValueError, TypeError, AttributeError, KeyError):
        raise HTTPException(400, "badKey") from None


def version(pub):
    return sha(canonical(normalize(pub)))


def stored(c, sub):
    return c.execute("SELECT pub, backup FROM users WHERE sub=?", (sub,)).fetchone()


def state(c, sub):
    row = stored(c, sub)
    if not row:
        return None
    pub = json.loads(row["pub"])
    return dict(
        pub=pub,
        version=version(pub),
        legacy=bool(row["backup"]),
        audio_count=c.execute(
            "SELECT COUNT(*) FROM jobs WHERE sub=? AND state='done' AND audio_removed=0",
            (sub,),
        ).fetchone()[0],
    )


def matches(c, user, expected):
    record = state(c, user["sub"])
    if not record or record["version"] != expected:
        raise HTTPException(409, "keyChanged")
    return record


def rotate(user, data):
    if (
        set(data) != {"pub", "version", "permit", "count"}
        or type(data["count"]) is not int
    ):
        visits.fail()
    pub = normalize(data["pub"])
    with db(True) as c:
        old = matches(c, user, data["version"])
        permit = c.execute(
            "SELECT 1 FROM reset_permits WHERE proof=? AND parent=? AND generation=? AND expires>?",
            (
                visits.digest(data["permit"]),
                user["id"],
                old["version"],
                int(time.time()),
            ),
        ).fetchone()
        if not permit:
            raise HTTPException(403, "reauthExpired")
        if old["audio_count"] != data["count"] or version(pub) == old["version"]:
            raise HTTPException(409, "keyChanged")
        if c.execute(
            "SELECT 1 FROM jobs WHERE sub=? AND state IN ('uploading','processing','queued')",
            (user["sub"],),
        ).fetchone():
            raise HTTPException(409, "inProgress")
        c.execute(
            "DELETE FROM stored_audio WHERE job_id IN (SELECT id FROM jobs WHERE sub=?)",
            (user["sub"],),
        )
        c.execute(
            "UPDATE jobs SET audio_removed=1 WHERE sub=? AND state='done'",
            (user["sub"],),
        )
        c.execute(
            "UPDATE users SET pub=?,backup='' WHERE sub=?",
            (json.dumps(pub), user["sub"]),
        )
        c.execute(
            "DELETE FROM reset_permits WHERE parent IN (SELECT id FROM sessions WHERE sub=?)",
            (user["sub"],),
        )
    return {"version": version(pub), "removed": old["audio_count"]}


def export_old(c, user, record):
    challenge = secrets.token_urlsafe(32)
    sealed = public_key(record["pub"]).encrypt(
        challenge.encode(),
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
        ),
    )
    c.execute(
        "INSERT OR REPLACE INTO legacy_proofs VALUES(?,?,?,?)",
        (user["id"], record["version"], visits.digest(challenge), visits.now() + 900),
    )
    return {
        "backup": json.loads(stored(c, user["sub"])["backup"]),
        "challenge": b64(sealed),
    }


def finish_export(c, user, record, answer):
    if not c.execute(
        "DELETE FROM legacy_proofs WHERE parent=? AND generation=? AND proof=? AND expires>?",
        (user["id"], record["version"], visits.digest(answer), visits.now()),
    ).rowcount:
        raise HTTPException(403, "wrongKey")
    c.execute("UPDATE users SET backup='' WHERE sub=?", (user["sub"],))
