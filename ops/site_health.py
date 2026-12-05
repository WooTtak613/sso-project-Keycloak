"""Anonymous, normal HTTPS requests and aggregate local availability checks."""

import json
import socket
import time
from urllib.parse import urlsplit
import httpx
from core import ROOT, db
from deployment import ISSUER, LOGIN_HOST
from hostnames import LEGACY, ORIGINS

LAB = "https://sites.google.com/view/impresslab"


def public():
    rows = {}
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=10) as client:
        for mapping in (ORIGINS, LEGACY):
            for role, origin in mapping.items():
                host = urlsplit(origin).hostname
                try:
                    socket.getaddrinfo(host, 443)
                except socket.gaierror as exc:
                    rows[host] = {
                        "dns": "not-found"
                        if exc.errno == socket.EAI_NONAME
                        else "unavailable"
                    }
                    continue
                try:
                    front = client.get(origin + "/")
                    if mapping is LEGACY:
                        rows[host] = {
                            "dns": "resolved",
                            "status": front.status_code,
                            "service_gone": front.status_code == 410,
                            "cloudflare": bool(front.headers.get("cf-ray")),
                        }
                        continue
                    identity = client.get(origin + "/api/me")
                    row = {
                        "dns": "resolved",
                        "status": front.status_code,
                        "cloudflare": bool(front.headers.get("cf-ray")),
                        "role_ok": identity.status_code == 200
                        and identity.json() == {"role": role, "user": None},
                        "no_store": identity.headers.get("cache-control") == "no-store",
                    }
                    if role == "home" and front.status_code == 200:
                        row["language"] = front.headers.get("content-language")
                        row["lab_home"] = (
                            'class="hero-copy"' in front.text and LAB in front.text
                        )
                    else:
                        row["sign_in_gate"] = (
                            front.status_code == 200 and 'id="gate-login"' in front.text
                        )
                        row["private_content_blocked"] = (
                            client.get(origin + "/session/content").status_code == 401
                        )
                    rows[host] = row
                except (httpx.HTTPError, ValueError) as exc:
                    rows[host] = {
                        "dns": "resolved",
                        "request_error": type(exc).__name__,
                    }
        try:
            origin = ISSUER
            resp = client.get(origin + "/.well-known/openid-configuration")
            rows[LOGIN_HOST] = {
                "status": resp.status_code,
                "cloudflare": bool(resp.headers.get("cf-ray")),
                "issuer_ok": resp.status_code == 200
                and resp.json().get("issuer") == origin,
            }
        except (httpx.HTTPError, ValueError) as exc:
            rows[LOGIN_HOST] = {"request_error": type(exc).__name__}
    return rows


def local():
    now = int(time.time())
    with db() as c:
        active = c.execute(
            "SELECT COUNT(*) FROM jobs WHERE state IN ('uploading','queued','processing')"
        ).fetchone()[0]
        accepted = c.execute(
            "SELECT COUNT(*) FROM upload_admissions WHERE accepted>?", (now - 600,)
        ).fetchone()[0]
    stamp = ROOT / "av-db/last-update-ok"
    return {
        "active_jobs": active,
        "queue_limit": 32,
        "accepted_last_10_min": accepted,
        "per_account_10_min_limit": 6,
        "av_update_checked_within_24h": stamp.exists()
        and 0 <= now - stamp.stat().st_mtime <= 86400,
        "cloudflare_rules_and_security_events": "dashboard verification required",
    }


def show(mode):
    print(
        json.dumps(
            public() if mode == "check-public" else local(),
            indent=2,
            ensure_ascii=False,
        )
    )
