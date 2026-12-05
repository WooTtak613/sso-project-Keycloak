"""Reconcile only exact application URLs on the three existing public clients."""

import json
from core import PRIVATE, db
from hostnames import LEGACY, ORIGINS, origins
from realm import admin_session


def urls(role):
    return {
        "redirectUris": [u + "/callback" for u in origins(role)],
        "webOrigins": list(origins(role)),
        "postLogout": [u + "/" for u in origins("home")],
    }


def selected(rep):
    return {
        "redirectUris": rep.get("redirectUris", []),
        "webOrigins": rep.get("webOrigins", []),
        "postLogout": (
            rep.get("attributes", {}).get("post.logout.redirect.uris") or ""
        ).split("##"),
    }


def fields_equal(a, b):
    return all(set(a[k]) == set(b[k]) for k in b)


def install(client, realm_name="projectsso", snapshot=None):
    base = f"/admin/realms/{realm_name}/clients"
    records = []
    for role in ORIGINS:
        name = "projectsso-" + role
        matches = client.get(base, params={"clientId": name})
        matches.raise_for_status()
        found = [c for c in matches.json() if c["clientId"] == name]
        if len(found) != 1:
            raise RuntimeError("Expected exactly one Keycloak client for " + role)
        path = base + "/" + found[0]["id"]
        response = client.get(path)
        response.raise_for_status()
        rep = response.json()
        old, desired = selected(rep), urls(role)
        retired = {
            "redirectUris": LEGACY[role] + "/callback",
            "webOrigins": LEGACY[role],
            "postLogout": LEGACY["home"] + "/",
        }
        if not rep.get("publicClient") or any(
            not set(old[k]) <= (set(v) | {retired[k]}) for k, v in desired.items()
        ):
            raise RuntimeError(
                "Review the existing client configuration before changing URLs for " + role
            )
        records.append((role, path, rep, old, desired))
    if snapshot is not None and not snapshot.exists():
        # Only public URL fields, never a client representation or credential.
        with snapshot.open("x") as out:
            json.dump({r: old for r, _, _, old, _ in records}, out, indent=2)
    for role, path, rep, old, desired in records:
        if not fields_equal(old, desired):
            rep["redirectUris"] = desired["redirectUris"]
            rep["webOrigins"] = desired["webOrigins"]
            rep.setdefault("attributes", {})["post.logout.redirect.uris"] = "##".join(
                desired["postLogout"]
            )
            client.put(path, json=rep).raise_for_status()
        refreshed = client.get(path)
        refreshed.raise_for_status()
        assert fields_equal(selected(refreshed.json()), desired)
    return [r for r, *_ in records]


def apply_languages(client, realm_name="projectsso", snapshot=None):
    path = "/admin/realms/" + realm_name

    def current():
        r = client.get(path)
        r.raise_for_status()
        data = r.json()
        return {
            k: data.get(k)
            for k in (
                "internationalizationEnabled",
                "defaultLocale",
                "supportedLocales",
                "displayName",
            )
        }

    old = current()
    if snapshot is not None and not snapshot.exists():
        with snapshot.open("x") as f:
            json.dump(old, f, indent=2, ensure_ascii=False)
    desired = {
        "internationalizationEnabled": True,
        "defaultLocale": "en",
        "supportedLocales": sorted(set(old["supportedLocales"] or ()) | {"en", "ko"}),
    }
    if old["displayName"] == "인천대 음성 딥페이크 탐지":
        desired["displayName"] = "IMPRESS Lab · Audio Deepfake Detection"
    if any(
        old.get(k) != v if k != "supportedLocales" else set(old.get(k) or ()) != set(v)
        for k, v in desired.items()
    ):
        client.put(path, json=desired).raise_for_status()
    actual = current()
    if any(
        actual.get(k) != v
        if k != "supportedLocales"
        else set(actual.get(k) or ()) != set(v)
        for k, v in desired.items()
    ):
        raise RuntimeError("Could not verify the Keycloak language settings.")


def retire_sessions():
    counts = {"sessions": 0, "pending_logins": 0}
    with db(True) as c:
        for role, origin in LEGACY.items():
            # Untagged records predate support for the current addresses.
            counts["sessions"] += c.execute(
                "DELETE FROM sessions WHERE role=? AND (origin=? OR origin IS NULL)",
                (role, origin),
            ).rowcount
            counts["pending_logins"] += c.execute(
                """DELETE FROM logins WHERE role=? AND (
                    NOT EXISTS(SELECT 1 FROM login_origins o WHERE o.id=logins.id)
                    OR EXISTS(SELECT 1 FROM login_origins o WHERE o.id=logins.id AND o.origin=?))""",
                (role, origin),
            ).rowcount
    return counts


def configure():
    with admin_session() as c:
        install(c, snapshot=PRIVATE / "app-host-urls-before-retirement.json")
        apply_languages(c, snapshot=PRIVATE / "site-locales-before.json")
    counts = retire_sessions()
    print(json.dumps({"verified_current_clients": len(ORIGINS), "retired": counts}))
