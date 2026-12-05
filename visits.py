"""A host session cookie and a capability held by a live document are both required."""

import hashlib
import hmac
import re
import secrets
import time
from fastapi import HTTPException
from core import sha
from hostnames import ORIGINS

HASH = re.compile(r"[0-9a-f]{64}\Z")
NONCE = re.compile(r"[A-Za-z0-9_-]{32,96}\Z")


def now():
    return int(time.time())


def fail():
    raise HTTPException(403, "badOrigin")


def digest(s):
    if not isinstance(s, str) or not NONCE.fullmatch(s):
        return ""
    return sha(s.encode())


def challenge(v):
    if not isinstance(v, str) or not HASH.fullmatch(v):
        fail()
    return v


def grant(c, session_id, proof_hash):
    c.execute(
        "INSERT OR IGNORE INTO tab_grants VALUES(?,?)",
        (session_id, challenge(proof_hash)),
    )


def mint(c, session_id, target, phase):
    if not isinstance(target, str) or target not in ORIGINS:
        fail()
    c.execute("DELETE FROM tab_tickets WHERE expires<=?", (now(),))
    if (
        c.execute(
            "SELECT COUNT(*) FROM tab_tickets WHERE parent=? AND phase NOT LIKE 'reload:%'",
            (session_id,),
        ).fetchone()[0]
        >= 32
    ):
        raise HTTPException(429)
    ticket = secrets.token_urlsafe(32)
    c.execute(
        "INSERT INTO tab_tickets VALUES(?,?,?,?,?)",
        (digest(ticket), session_id, target, phase, now() + 30),
    )
    return ticket


def take(c, ticket, target, phase):
    key = digest(ticket)
    row = c.execute(
        """SELECT s.* FROM tab_tickets t JOIN sessions s ON s.id=t.parent
      WHERE t.id=? AND t.target=? AND t.phase=? AND t.expires>? AND s.expires>?
      AND COALESCE(s.absolute_exp,s.expires)>?""",
        (key, target, phase, now(), now(), now()),
    ).fetchone()
    if not row:
        raise HTTPException(401, "authRequired")
    c.execute("DELETE FROM tab_tickets WHERE id=?", (key,))
    return row


def current(c, parent):
    return c.execute(
        "SELECT * FROM sessions WHERE id=? AND expires>? AND COALESCE(absolute_exp,expires)>?",
        (parent, now(), now()),
    ).fetchone()


# Each top-level HTML response gets a new, one-use nonce. Its cookie marker is public.
# Dedicated slots keep these unauthenticated requests out of the SSO-ticket budget.
RELOAD_SLOTS = 16
MARKER = "__Host-projectsso-doc-"


def new_document(c, parent, role):
    now_s = now()
    if not current(c, parent):
        return None
    c.execute("DELETE FROM tab_tickets WHERE expires<=?", (now_s,))
    pending = {
        r["phase"]: r["id"]
        for r in c.execute(
            "SELECT id,phase FROM tab_tickets WHERE parent=? AND target=? AND phase LIKE 'reload:%' ORDER BY expires,rowid",
            (parent, role),
        )
    }
    phase = next(
        (f"reload:{i}" for i in range(RELOAD_SLOTS) if f"reload:{i}" not in pending),
        None,
    )
    if phase is None:
        phase = next(iter(pending))
        c.execute("DELETE FROM tab_tickets WHERE id=?", (pending[phase],))
    token = secrets.token_urlsafe(32)
    c.execute(
        "INSERT INTO tab_tickets VALUES(?,?,?,?,?)",
        (digest(token), parent, role, phase, now_s + 30),
    )
    return (token, MARKER + phase.split(":")[1])


def reload_key(raw_cookie, role, grant_id):
    # Neither the public grant id nor a copied database yields this per-document key.
    return hmac.digest(
        raw_cookie.encode(),
        f"projectsso/reload-key/v1/{role}/{grant_id}".encode(),
        "sha256",
    )


def resume(c, current_session, role, raw_cookie, args, new_grant):
    def denied():
        raise HTTPException(401, "authRequired")

    if not current_session:
        denied()
    parent = current_session["id"]
    doc = digest(args.get("document"))
    previous = challenge(args.get("previous"))
    tag = challenge(args.get("tag"))
    if not doc or previous == new_grant or not current(c, parent):
        denied()
    if not c.execute(
        "SELECT 1 FROM tab_grants WHERE session_id=? AND proof=?", (parent, previous)
    ).fetchone():
        denied()
    expected = hmac.new(
        reload_key(raw_cookie, role, previous),
        f"projectsso/reload/v1/{role}/{doc}".encode(),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, tag):
        denied()
    if not c.execute(
        """DELETE FROM tab_tickets WHERE id=? AND parent=? AND target=?
           AND phase LIKE 'reload:%' AND expires>?""",
        (doc, parent, role, now()),
    ).rowcount:
        denied()
    c.execute(
        "DELETE FROM tab_grants WHERE session_id=? AND proof=?", (parent, previous)
    )
    grant(c, parent, new_grant)
