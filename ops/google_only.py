"""The project realm delegates all interactive authentication to its school IdP."""

BROWSER = "projectsso-google-browser"
FIRST_LOGIN = "projectsso-google-first"
REDIRECT_CONFIG = "projectsso-default-google"
FLOWS = {
    BROWSER: [
        ("auth-cookie", "ALTERNATIVE"),
        ("identity-provider-redirector", "ALTERNATIVE"),
    ],
    FIRST_LOGIN: [("idp-create-user-if-unique", "REQUIRED")],
}
FLAGS = dict(
    registrationAllowed=False,
    resetPasswordAllowed=False,
    editUsernameAllowed=False,
    registrationEmailAsUsername=False,
    loginWithEmailAllowed=False,
    duplicateEmailsAllowed=True,
)
MAPPER = dict(
    name="projectsso-google-subject",
    identityProviderAlias="google",
    identityProviderMapper="oidc-username-idp-mapper",
    config={
        "template": "${ALIAS}.${CLAIM.sub}",
        "target": "LOCAL",
        "syncMode": "IMPORT",
    },
)


def realm_flows():
    definitions = []
    for alias, rules in FLOWS.items():
        executions = []
        for index, (auth, requirement) in enumerate(rules, start=1):
            row = dict(
                authenticator=auth,
                requirement=requirement,
                priority=index * 10,
                authenticatorFlow=False,
            )
            if auth == "identity-provider-redirector":
                row["authenticatorConfig"] = REDIRECT_CONFIG
            executions.append(row)
        definitions.append(
            dict(
                alias=alias,
                providerId="basic-flow",
                topLevel=True,
                builtIn=False,
                authenticationExecutions=executions,
            )
        )
    return dict(
        browserFlow=BROWSER,
        authenticationFlows=definitions,
        authenticatorConfig=[
            dict(alias=REDIRECT_CONFIG, config={"defaultProvider": "google"})
        ],
    )


def get(client, url):
    return client.get(url).raise_for_status().json()


def ensure_flows(client, base):
    auth = base + "/authentication"
    existing = {flow["alias"] for flow in get(client, auth + "/flows")}
    for alias, rules in FLOWS.items():
        if alias not in existing:
            client.post(
                auth + "/flows",
                json=dict(
                    alias=alias, providerId="basic-flow", topLevel=True, builtIn=False
                ),
            ).raise_for_status()
        path = auth + "/flows/" + alias + "/executions"
        rows = get(client, path)
        expected = [provider for provider, _ in rules]
        if [row.get("providerId") for row in rows] != expected[: len(rows)]:
            raise RuntimeError("Unexpected executions in " + alias)
        for provider, _ in rules[len(rows) :]:
            client.post(
                path + "/execution", json={"provider": provider}
            ).raise_for_status()
        rows = get(client, path)
        if [row.get("providerId") for row in rows] != expected:
            raise RuntimeError("Incomplete flow " + alias)
        for row, (provider, requirement) in zip(rows, rules, strict=True):
            if row["requirement"] != requirement:
                client.put(
                    path, json={**row, "requirement": requirement}
                ).raise_for_status()
            if provider == "identity-provider-redirector":
                config = {
                    "alias": REDIRECT_CONFIG,
                    "config": {"defaultProvider": "google"},
                }
                if row.get("authenticationConfig"):
                    old = get(client, auth + "/config/" + row["authenticationConfig"])
                    if old.get("config") != config["config"]:
                        raise RuntimeError("Unexpected default provider in " + alias)
                else:
                    client.post(
                        auth + "/executions/" + row["id"] + "/config", json=config
                    ).raise_for_status()


def install(client, realm_name):
    base = "/admin/realms/" + realm_name
    instance = base + "/identity-provider/instances/google"
    provider = get(client, instance)
    if realm_name == "projectsso":
        checks = dict(
            hostedDomain="inu.ac.kr",
            filteredByClaim="true",
            claimFilterName="email_verified",
            claimFilterValue="true",
            validateSignature="true",
        )
        if not (
            provider["providerId"] == "google"
            and provider["enabled"]
            and all(provider["config"].get(k) == v for k, v in checks.items())
        ):
            raise RuntimeError("Verify school Google provider settings first")
    ensure_flows(client, base)
    mappers = get(client, instance + "/mappers")
    for item in mappers:
        if (
            item["identityProviderMapper"] == MAPPER["identityProviderMapper"]
            or item["name"] == MAPPER["name"]
        ):
            if any(item.get(k) != v for k, v in MAPPER.items()):
                raise RuntimeError("Unexpected Google username mapper")
            break
    else:
        client.post(instance + "/mappers", json=MAPPER).raise_for_status()
    profile_url = base + "/users/profile"
    profile = get(client, profile_url)
    changed = False
    for attr in profile["attributes"]:
        if attr["name"] not in {"firstName", "lastName"}:
            continue
        if "required" in attr:
            del attr["required"]
            changed = True
        # Names come from the school directory. Users do not maintain them here.
        editors = attr["permissions"]["edit"]
        if "user" in editors:
            editors.remove("user")
            changed = True
    if changed:
        client.put(profile_url, json=profile).raise_for_status()
    password_url = base + "/authentication/required-actions/UPDATE_PASSWORD"
    password = get(client, password_url)
    if password["enabled"] or password["defaultAction"]:
        client.put(
            password_url, json={**password, "enabled": False, "defaultAction": False}
        ).raise_for_status()
    # Set duplicate email policy before the new first-login flow is selected.
    current = get(client, base)
    if any(current.get(k) != v for k, v in FLAGS.items()):
        client.put(base, json=FLAGS).raise_for_status()
    if (
        provider.get("firstBrokerLoginFlowAlias") != FIRST_LOGIN
        or provider["config"].get("prompt") != "select_account"
    ):
        client.put(
            instance,
            json={
                **provider,
                "firstBrokerLoginFlowAlias": FIRST_LOGIN,
                "config": {**provider["config"], "prompt": "select_account"},
            },
        ).raise_for_status()
    if current.get("browserFlow") != BROWSER:
        client.put(base, json={"browserFlow": BROWSER}).raise_for_status()
