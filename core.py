import base64
import hashlib
import json
import os
import shutil
import sqlite3
import time
import threading
from contextlib import contextmanager
from pathlib import Path

from hostnames import ORIGINS as ORIGINS

from deployment import ISSUER as ISSUER, PROJECT as PROJECT, runtime_dir

ROOT = runtime_dir()
PRIVATE = ROOT / "private"
JOBS = ROOT / "jobs"
MAX_FILE = 100_000_000
MAX_SECONDS = 600
CHUNK = 8 * 1024**2
LIMIT = 500_000_000_000
SYSTEM_HEADROOM = 4_000_000_000
REV = "fb6ce85de12c2c5a509d89114adaf827dd75f49f"
LOCAL = "http://127.0.0.1:8080/realms/projectsso/protocol/openid-connect"
TYPES = {"wav", "mp3", "flac", "m4a", "ogg", "mp4", "mov", "webm", "mkv"}


def b64(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def unb64(s):
    return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canonical(d):
    return json.dumps(
        d, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()


@contextmanager
def db(write=False):
    c = sqlite3.connect(PRIVATE / "service.db", timeout=45, isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA secure_delete=ON")
        c.execute(
            f"PRAGMA max_page_count={LIMIT // c.execute('PRAGMA page_size').fetchone()[0]}"
        )
        c.execute("PRAGMA journal_size_limit=16777216")
        if write:
            c.execute("BEGIN IMMEDIATE")
        yield c
        if write:
            c.commit()
    finally:
        c.close()


def init():
    os.umask(0o077)
    for p in [ROOT, PRIVATE, JOBS]:
        p.mkdir(parents=True, exist_ok=True)
        p.chmod(0o700)
    with db() as c:
        if not c.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
            c.execute("PRAGMA auto_vacuum=INCREMENTAL")
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(sub TEXT PRIMARY KEY, pub TEXT NOT NULL, backup TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, role TEXT, sub TEXT, sid TEXT,
          email TEXT, csrf TEXT, expires INTEGER);
        CREATE INDEX IF NOT EXISTS sessions_sid ON sessions(sid);
        CREATE TABLE IF NOT EXISTS logins(id TEXT PRIMARY KEY, role TEXT, verifier TEXT, nonce TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS login_origins(id TEXT PRIMARY KEY REFERENCES logins(id) ON DELETE CASCADE,
          origin TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS logins_expiry ON logins(role,expires);
        CREATE TABLE IF NOT EXISTS revoked_sids(sid TEXT PRIMARY KEY, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS jobs(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
          sub TEXT NOT NULL REFERENCES users(sub), name TEXT NOT NULL, size INTEGER NOT NULL,
          created INTEGER NOT NULL, updated INTEGER NOT NULL, state TEXT NOT NULL,
          chunks INTEGER DEFAULT 0, reserved INTEGER DEFAULT 0, error TEXT, report TEXT, sig TEXT);
        CREATE TABLE IF NOT EXISTS upload_admissions(sub TEXT NOT NULL, accepted INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS admissions_owner ON upload_admissions(sub,accepted);
        CREATE INDEX IF NOT EXISTS admissions_time ON upload_admissions(accepted);
        CREATE TABLE IF NOT EXISTS stored_audio(job_id TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE, ciphertext BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS tab_grants(session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE, proof TEXT NOT NULL, PRIMARY KEY(session_id,proof));
        CREATE TABLE IF NOT EXISTS tab_tickets(id TEXT PRIMARY KEY,parent TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,target TEXT NOT NULL,phase TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS tab_intents(flow TEXT PRIMARY KEY REFERENCES logins(id) ON DELETE CASCADE, mode TEXT NOT NULL,challenge TEXT NOT NULL,parent TEXT NOT NULL,generation TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS legacy_proofs(parent TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE, generation TEXT NOT NULL, proof TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS reset_permits(proof TEXT PRIMARY KEY,parent TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,generation TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS jobs_owner ON jobs(sub,state,seq);
        """)
        c.execute("DELETE FROM logins WHERE expires < ?", (time.time(),))
        c.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))
    with db(True) as c:
        if "audio_removed" not in {r[1] for r in c.execute("PRAGMA table_info(jobs)")}:
            c.execute(
                "ALTER TABLE jobs ADD COLUMN audio_removed INTEGER NOT NULL DEFAULT 0"
            )
        if "origin" not in {r[1] for r in c.execute("PRAGMA table_info(sessions)")}:
            c.execute("ALTER TABLE sessions ADD COLUMN origin TEXT")
        c.execute(
            "DELETE FROM upload_admissions WHERE accepted<=?", (int(time.time()) - 600,)
        )
        if "logout_token" not in {
            r[1] for r in c.execute("PRAGMA table_info(sessions)")
        }:
            c.execute("ALTER TABLE sessions ADD COLUMN logout_token BLOB")
        if "absolute_exp" not in {
            r[1] for r in c.execute("PRAGMA table_info(sessions)")
        }:
            c.execute("ALTER TABLE sessions ADD COLUMN absolute_exp INTEGER")
            c.execute("UPDATE sessions SET absolute_exp=expires")


class StorageBudget:
    """One admission worker reserves conservatively between filesystem measurements."""

    def __init__(self):
        self.lock = threading.Lock()
        self.next_scan = 0.0
        self.upper = 0

    def refresh(self):
        if time.monotonic() < self.next_scan:
            return
        with db() as c:
            upper = c.execute("SELECT COALESCE(SUM(reserved),0) FROM jobs").fetchone()[
                0
            ]

        def onerror(error):
            if not isinstance(error, FileNotFoundError):
                raise error

        for base, _, files in os.walk(ROOT, onerror=onerror, followlinks=False):
            for name in files:
                try:
                    upper += (Path(base) / name).lstat().st_size
                except FileNotFoundError:
                    pass
        self.upper = upper
        self.next_scan = time.monotonic() + 60

    def allows(self, c, size):
        pending = c.execute("SELECT COALESCE(SUM(reserved),0) FROM jobs").fetchone()[0]
        return (
            self.upper + size + SYSTEM_HEADROOM <= LIMIT
            and shutil.disk_usage(ROOT).free >= pending + size + SYSTEM_HEADROOM
        )


def discard(c, row):
    c.execute(
        "UPDATE jobs SET state='discarded',reserved=0,report=NULL,sig=NULL WHERE id=?",
        (row["id"],),
    )


def purge():
    # Only terminal, committed tombstones are eligible; repeated runs recover interrupted deletion.
    with db(True) as c:
        for row in c.execute("SELECT id FROM jobs WHERE state='discarded'").fetchall():
            p = JOBS / row["id"]
            if p.exists():
                shutil.rmtree(p)
            c.execute("DELETE FROM jobs WHERE id=?", (row["id"],))


def finish_result(job, report, sig, ciphertext):
    with db(True) as c:
        cur = c.execute(
            "UPDATE jobs SET state='done',report=?,sig=?,updated=?,reserved=0 WHERE id=? AND state='processing'",
            (report, sig, int(time.time()), job["id"]),
        )
        if cur.rowcount != 1:
            raise RuntimeError("job state changed")
        c.execute("INSERT INTO stored_audio VALUES(?,?)", (job["id"], ciphertext))
        for row in c.execute(
            "SELECT id FROM jobs WHERE sub=? AND state='done' ORDER BY seq DESC LIMIT -1 OFFSET 5",
            (job["sub"],),
        ).fetchall():
            discard(c, row)
    purge()
