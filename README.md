# NEX AI Rust Edition

A Rust/Axum server port of the uploaded NEX AI v7.12 application. The existing chat workspace HTML/CSS/JavaScript is retained and adjusted to talk to the Rust API. The separate `/admin` page provides first-run setup, model configuration, provider-key management, app settings, and password controls.

## Current migration scope

### Included

- Original chat workspace layout, responsive styling, and existing client-side interactions.
- Rust + Tokio + Axum HTTP server with streaming SSE responses.
- Provider adapters for Gemini, Anthropic, and OpenAI-compatible APIs: OpenAI, Groq, OpenRouter, Mistral, xAI, Together, Hugging Face, and HTTPS custom endpoints.
- Server-side API-key storage. Secrets are never returned to the browser.
- First-run user/admin password setup and login.
- Argon2id password hashes with a private server-side pepper.
- HttpOnly, SameSite session cookies with idle expiry and failed-login throttling.
- Encrypted configuration, chat history, uploaded files, and upload staging using XChaCha20-Poly1305.
- Chat create/list/load/append/update/truncate/rename/pin/delete operations.
- File upload chunks up to 25 MiB in total, with authenticated media retrieval.
- Security headers, same-origin request checks, body-size limits, strict HTTPS provider connections, connection pooling, and no automatic provider redirects.
- A reduced-motion accessibility mode and CSS transition tuning for smoother UI behavior.

### Not yet ported from the PHP edition

This is a staged backend migration, not yet a 1:1 replacement for every PHP module. The following original modules are not implemented in this Rust edition and return an explicit unsupported response rather than pretending to work:

- B2 Hybrid / external object storage management and bandwidth tools.
- Locked Folder / per-chat password vault and vault move operations.
- Server TTS configuration and provider voices.
- Gemini Live token generation / live voice sessions.
- Advanced web search planning, result fetching, scraping, image search, and image generation backend actions.
- Full usage accounting, historical pricing records, and request logs.
- Model-logo asset management and PHP-specific media/admin utilities.

The chat page remains visually based on the supplied frontend. The Rust admin page is a clean replacement panel, not a pixel-perfect port of the original PHP admin panel. Please test every workflow you rely on before switching away from the PHP version.

## Local run

Requires a current stable Rust toolchain.

```bash
cargo run --release
```

Open `http://127.0.0.1:10000/` for the chat workspace and `http://127.0.0.1:10000/admin` for setup and administration. The first admin visit creates separate chat and admin passwords (5 to 128 characters).

The server reads `PORT` from the environment and defaults to `10000`. The included GitHub Actions workflow runs `cargo check`, `cargo test`, and a release build when you push the source to GitHub.

## Important environment variables

- `NEX_DATA_DIR`: encrypted data directory. Defaults to `./nexai_data`.
- `NEX_MASTER_KEY`: optional 64-character hexadecimal key (32 bytes). If omitted, a private `.master_key` file is created automatically in `NEX_DATA_DIR`.
- `NEX_PASSWORD_PEPPER`: optional stable password pepper. If omitted, a private `.password_pepper` file is created automatically in `NEX_DATA_DIR`.
- `RUST_LOG`: tracing filter. Defaults to `nex_ai_rust=info,tower_http=info`.

**Back up the data directory and its master key together.** If the master key is lost, encrypted app data cannot be recovered. If you set either key through environment variables, keep that value stable across deploys. Do not commit keys, provider secrets, or `nexai_data/` to Git.

## Render

`render.yaml` defines a separate free Rust web service in Singapore, with `/health` as its health check. The free service filesystem is ephemeral. That means the first-run passwords, provider keys, chat history, uploads, and automatically generated encryption keys can be lost on a restart, redeploy, or instance replacement. A free Render deployment is suitable for a temporary demo only, not durable personal data.

For durable use, attach a persistent disk on a plan that supports it and set `NEX_DATA_DIR` to a directory under the disk mount path (for example `/var/data/nexai_data`). Keep the same persistent mount and keys between deployments. Do not use the sample free service for important or irreplaceable data.

## Security notes

- The app is designed for a single private workspace, not multi-tenant hosting. Do not expose it publicly without reviewing the threat model and adding owner-specific authorization.
- Provider responses and prompts are processed by the selected external AI provider. At-rest encryption protects app files on disk, not prompts sent to providers.
- The browser frontend still loads the Puter client library and Google Fonts from their respective CDNs, as in the source design.
- Custom provider endpoints must use HTTPS. Private IP literals and obvious local hostnames are blocked; only configure trusted provider endpoints.
- Session cookies are in-memory server sessions, so logging in again is required after a server restart.
- Uploads are authenticated and encrypted at rest. The application validates file type by extension and checks common image signatures; it does not perform antivirus scanning or content disarm/reconstruction.
- No application can guarantee security solely from framework choice. Review deployment permissions, persistent storage, backups, access control, and provider account limits before public release.

## Health endpoint

`GET /health` returns a small JSON response containing the service and version. It does not expose configuration, key material, or user data.