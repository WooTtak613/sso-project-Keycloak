# Audio Deepfake Detection

Upload an audio or video clip to see where DF Arena detects signs of synthetic speech. The service scores the first minute and lets you play back the full audio track. The analysis and results pages share a Google sign-in through Keycloak.

[Open the live site](https://audio.wootk.com/) · [System architecture](docs/architecture.md) · [Model and licenses](docs/third-party.md)

## Using the service

1. Sign in with your Incheon National University Google account. Open [Results](https://results.wootk.com/) to create a playback key and save the private key file.
2. Open [Analysis](https://detect.wootk.com/) and upload a file up to 100 MB and 10 minutes long. For video, the service extracts the first audio track.
3. Return to Results to see scores for individual segments and their average. Only the first 60 seconds contribute to the scores, even when the recording is longer. Use your private key to play the saved audio.

Each account can keep up to five completed results. You can read your scores and signed reports with your Google account alone. If you lose your playback key, creating a replacement removes the previously saved audio. The reports remain available.

## Where to find the code

- [Web application](app.py) and [page templates](pages/layout.html) for the home, analysis and results pages.
- [Authentication](identity.py) and [Keycloak configuration](ops/realm.py) for Google sign-in and single sign-on across the services.
- [Media processing](media.py) and [background worker](worker.py) for audio extraction, model inference, encryption and report signing.

## Running your own instance

Use a fresh Linux x86-64 environment with user systemd services. Provisioning requires network access, a C compiler, make, ACL tools and bubblewrap. The service runs on Python 3.12 and uses FastAPI, SQLite, Keycloak and Caddy. Model weights and scanning tools are downloaded separately.

1. Copy [site.example.json](site.example.json) to `site.local.json`. Set `domain` to a domain you control and `runtime` to an absolute directory outside the source tree. Use a dedicated runtime for each deployment.
2. Run `python3 ops/provision.py` to install the runtime and dependencies. Then run `./projectsso start`.
3. Connect the [public hostnames](docs/architecture.md#hosts-and-callbacks) over HTTPS. Register the Google callback and run `./projectsso google-config` in a private terminal to enter the OAuth client credentials.
4. Use `./projectsso status` to check the services and `./projectsso stop` to stop them.

English is the default interface language. Korean is available from the language menu. The public source uses a plain home banner. The live site uses separate lab artwork.
