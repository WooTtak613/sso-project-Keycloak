import getpass
import sys
from contextlib import contextmanager
from channels import keycloak_client
from core import ORIGINS, PRIVATE
from hostnames import origins
import google_only


@contextmanager
def admin_session():
    with keycloak_client(base_url="http://127.0.0.1:8080", timeout=30) as client:
        token = client.post(
            "/realms/master/protocol/openid-connect/token",
            data=dict(
                client_id="admin-cli",
                grant_type="password",
                username="projectsso-admin",
                password=(PRIVATE / "kc-bootstrap").read_text(),
            ),
        )
        token.raise_for_status()
        client.headers["Authorization"] = "Bearer " + token.json()["access_token"]
        yield client


def realm():
    clients = []
    note = dict(
        name="login provider",
        protocol="openid-connect",
        protocolMapper="oidc-usersessionmodel-note-mapper",
        config={
            "user.session.note": "identity_provider",
            "claim.name": "idp",
            "jsonType.label": "String",
            "id.token.claim": "true",
        },
    )
    for role, url in ORIGINS.items():
        clients.append(
            dict(
                clientId="projectsso-" + role,
                name="Project SSO " + role,
                enabled=True,
                publicClient=True,
                protocol="openid-connect",
                standardFlowEnabled=True,
                implicitFlowEnabled=False,
                directAccessGrantsEnabled=False,
                serviceAccountsEnabled=False,
                redirectUris=[u + "/callback" for u in origins(role)],
                webOrigins=list(origins(role)),
                attributes={
                    "pkce.code.challenge.method": "S256",
                    "post.logout.redirect.uris": "##".join(
                        u + "/" for u in origins("home")
                    ),
                },
                protocolMappers=[note],
            )
        )
    return dict(
        realm="projectsso",
        enabled=True,
        displayName="IMPRESS Lab · Audio Deepfake Detection",
        internationalizationEnabled=True,
        defaultLocale="en",
        supportedLocales=["en", "ko"],
        sslRequired="external",
        rememberMe=False,
        bruteForceProtected=True,
        ssoSessionIdleTimeout=1800,
        ssoSessionMaxLifespan=28800,
        clients=clients,
        **google_only.FLAGS,
        **google_only.realm_flows(),
    )


def configure():
    if not sys.stdin.isatty():
        raise SystemExit("Run this command in a private terminal.")
    cid = input("Google OAuth web client ID: ").strip()
    secret = getpass.getpass("Google OAuth Client Secret: ").strip()
    if not cid.endswith(".apps.googleusercontent.com") or not secret:
        raise SystemExit("Check the Google OAuth client ID and secret.")
    with admin_session() as client:
        google_only.ensure_flows(client, "/admin/realms/projectsso")
        provider = dict(
            alias="google",
            providerId="google",
            enabled=True,
            trustEmail=True,
            storeToken=False,
            firstBrokerLoginFlowAlias=google_only.FIRST_LOGIN,
            config=dict(
                clientId=cid,
                clientSecret=secret,
                defaultScope="openid email profile",
                prompt="select_account",
                hostedDomain="inu.ac.kr",
                filteredByClaim="true",
                claimFilterName="email_verified",
                claimFilterValue="true",
                syncMode="FORCE",
                validateSignature="true",
                useJwksUrl="true",
                jwksUrl="https://www.googleapis.com/oauth2/v3/certs",
            ),
        )
        base = "/admin/realms/projectsso/identity-provider/instances"
        exists = client.get(base + "/google")
        if exists.status_code == 404:
            r = client.post(base, json=provider)
        else:
            exists.raise_for_status()
            r = client.put(base + "/google", json=provider)
        r.raise_for_status()
        google_only.install(client, "projectsso")
    print("Google sign-in is configured for Incheon National University.")
