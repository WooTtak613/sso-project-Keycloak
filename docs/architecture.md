# System architecture

The home page links two services that share an identity provider and a SQLite database. Analysis accepts uploads and runs the detector. Results lets each user read their reports and play their saved audio. Each service manages its own session.

## Sign-in across services

1. When a user signs in to Analysis, Keycloak redirects the browser to Google. The live deployment accepts verified Incheon National University accounts.
2. Keycloak returns an authorization code to Analysis. The service exchanges the code and its PKCE verifier for tokens, checks the state and nonce, and verifies the ID token signature, issuer, audience and expiration. It then issues a session cookie scoped to the Analysis host.
3. When the user opens Results, Keycloak recognizes its existing session. Results completes a separate authorization flow for its own client and issues its own cookie. The user can move between the two services without selecting a Google account again.

An open tab can be refreshed without signing in again. After all site tabs are closed, the next visit requires the user to choose a Google account. Signing out ends the Keycloak session and the linked application sessions, including access in other open tabs. The user's Google session can remain active.

## From upload to report

- ClamAV scans the uploaded file. FFmpeg runs in a restricted environment and extracts the first audio track as mono audio sampled at 16 kHz.
- DF Arena analyzes up to 60 seconds from the start. It scores overlapping windows of about four seconds and uses a single window for shorter clips. The report records each window's time range, its model scores and the mean score for each class. These are model estimates for the portion analyzed.
- For playback, the worker encrypts the full normalized audio track with a fresh AES-GCM key and wraps that key with the user's RSA public key. SQLite stores the encrypted audio and the signed report. The worker signs the report with Ed25519.
- The browser uses the user's private key for playback. Newly generated private keys stay with the user. A copy of the database alone does not provide a playback key for recordings created this way. Scores, filenames and other report metadata are readable in the database.

## Hosts and callbacks

| Host | Purpose |
| --- | --- |
| `audio.<domain>` | Home and service navigation |
| `detect.<domain>` | File uploads and analysis (Service A) |
| `results.<domain>` | Reports and playback (Service B) |
| `login.<domain>` | Keycloak sign-in |

Each application registers `/callback` on its own host. Register `https://login.<domain>/realms/projectsso/broker/google/endpoint` as the authorized redirect URI for the Google OAuth web client. Replace `<domain>` with your deployment domain.

The [realm configuration](../ops/realm.py) defines the OpenID Connect clients. The [proxy configuration](../ops/Caddyfile) routes public requests. The example domain is `sso.test`. The deployment reads its domain and runtime directory from `site.local.json`, with optional overrides through `PROJECTSSO_SITE_DOMAIN` and `PROJECTSSO_RUNTIME`. Keep credentials out of that file.
