# Model and third-party software

## DF Arena

The service uses [DF Arena 1B V1](https://huggingface.co/Speech-Arena-2025/DF_Arena_1B_V_1/blob/fb6ce85de12c2c5a509d89114adaf827dd75f49f/README.md) from Speech-Arena-2025, pinned to revision `fb6ce85de12c2c5a509d89114adaf827dd75f49f`. See [Kulkarni et al., RAPTOR](https://arxiv.org/abs/2603.06164) for the research behind the model.

The [upstream license](../static/DF-Arena-LICENSE.txt) distinguishes MIT-licensed upstream code from the authors' contributions, which carry non-commercial terms. It also gives instructions for commercial use. Provisioning downloads the model separately. This repository does not redistribute its implementation or weights.

## Browser cryptography

The browser uses selected files from [@noble/hashes](https://github.com/paulmillr/noble-hashes) version 2.4.0. The [package record](../static/vendor/noble-hashes-2.4.0/source.json) identifies the distribution and file checksums. The [original license](../static/vendor/noble-hashes-2.4.0/LICENSE) accompanies the source.

## Runtime dependencies

[Keycloak](https://github.com/keycloak/keycloak/blob/26.8.2/LICENSE.txt) provides single sign-on, OpenJDK runs Keycloak, and [Caddy](https://github.com/caddyserver/caddy/blob/master/LICENSE) routes incoming requests. The [distribution manifest](../ops/distributions.json) records release URLs and checksums. Refer to the legal notices shipped with your JDK distribution.

FFmpeg extracts audio, ClamAV scans uploads, and FastAPI serves the web application. [FFmpeg's licensing guide](https://ffmpeg.org/legal.html) explains how build options affect its terms. These dependencies retain their respective licenses and are installed separately.

This repository does not specify a separate license for the application code. Third-party notices apply to the components they identify.
