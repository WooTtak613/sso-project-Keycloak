"""Rolling upload quota. Called within the same SQLite transaction as admission."""

from fastapi import HTTPException

WINDOW = 600
MAX_NEW = 6


def check(c, subject, now):
    count, oldest = c.execute(
        "SELECT COUNT(*), MIN(accepted) FROM upload_admissions WHERE sub=? AND accepted>?",
        (subject, now - WINDOW),
    ).fetchone()
    if count >= MAX_NEW:
        wait = max(1, oldest + WINDOW - now)
        raise HTTPException(
            429,
            {"key": "rateLimit", "wait": wait},
            headers={"Retry-After": str(wait)},
        )


def accepted(c, subject, now):
    c.execute("DELETE FROM upload_admissions WHERE accepted<=?", (now - WINDOW,))
    c.execute("INSERT INTO upload_admissions(sub,accepted) VALUES(?,?)", (subject, now))
