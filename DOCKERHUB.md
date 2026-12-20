# OpenSLO

Lightweight **OIDC Single Logout (SLO) broker**, **JWT cookie guard**, and **forward-auth reverse proxy** written in Rust — with native classical (**RSA / ECDSA**) and post-quantum (**ML-DSA-65 / ML-DSA-87**, FIPS 204) signature verification.

- **Source & Issues:** https://github.com/samstill/OpenSLO
- **Releases & Binaries:** https://github.com/samstill/OpenSLO/releases
- **Architectures:** `linux/amd64`, `linux/arm64`
- **License:** Apache-2.0
- **Footprint:** ~4.5 MB stripped Rust binary, ~1–2 MiB idle RAM

---

## Quick Pull

```bash
docker pull <your-dockerhub-user>/openslo:latest
```

Also mirrored on GitHub Container Registry:

```bash
docker pull ghcr.io/samstill/openslo:latest
```

---

## Why OpenSLO?

Many self-hosted apps support OIDC SSO login (and even auto-login), but **do not support OIDC Back-Channel Logout** — so logging out of your identity provider (Pocket ID, Authentik, Keycloak, Authelia, Zitadel, etc.) leaves sessions alive across apps.

OpenSLO closes that gap using three modes:

| Mode | Use Case |
| --- | --- |
| **`broker`** | Accepts `POST /_sso/backchannel-logout`, validates `logout+jwt` (with JTI replay protection), records global revocations in SQLite, and delivers **HMAC-SHA256 signed revoke webhooks** from a persistent retry outbox. |
| **`guard`** | Reverse-proxies an app with its own OIDC login (including WebSockets). Verifies JWT cookies (supports prefix wildcards like `app_session_at*`), immediately rejects/clears revoked cookies, and rewrites `logout_path` to global end-session. |
| **`forward`** | Owns the full OIDC Authorization Code + PKCE (`S256`) session, strips spoofable identity headers, enforces `allowed_groups`, and injects trusted identity headers upstream. |

---

## Docker Compose Example

Download `config.example.toml` and `.env.example` from the repository, populate your own domains/client IDs/secrets (zero hardcoded domains), then run:

```yaml
services:
  openslo:
    image: ghcr.io/samstill/openslo:latest
    container_name: openslo
    restart: unless-stopped
    user: "1001:1001"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:size=16m,mode=1777
    mem_limit: 64m
    env_file:
      - .env
    environment:
      - CONFIG_PATH=/config/config.toml
      - RUST_LOG=info
    volumes:
      - ./config/config.toml:/config/config.toml:ro
      - ./data:/data
    ports:
      - "127.0.0.1:8088:8080"
```

Healthcheck:

```bash
curl -s http://127.0.0.1:8088/_sso/health
# {"db":true,"status":"ok"}
```

---

## Endpoints

| Endpoint | Method | Description |
| --- | --- | --- |
| `/_sso/health`, `/healthz` | `GET` | Health status and SQLite ping (`200` / `503`). |
| `/_sso/backchannel-logout` | `POST` | OIDC Back-Channel Logout receiver (`logout_token`, 64 KiB cap). |
| `/_sso/start` | `GET` | Starts OIDC Authorization Code + PKCE (`S256`) flow (`forward` mode). |
| `/_sso/callback` | `GET` | Completes login with single-use `state`, CSRF cookie, and `nonce` check. |
| `/_sso/logout` | `ANY` | Clears session, records global revocation, fans out webhooks, redirects to `end_session_endpoint`. |
| `/_sso/auth` | `GET` | Forward-auth subrequest check (`200` with identity headers or `401`). |

Register `https://<your-openslo-host>/_sso/backchannel-logout` as the Back-Channel Logout URL in your OIDC provider.

---

## Webhook Signature Verification

Every `revoke_url` receives:

- `Content-Type: application/json`
- `X-SSO-Event: logout`
- `X-SSO-Timestamp: <unix_secs>`
- `X-SSO-Signature: sha256=<hex(HMAC-SHA256(revoke_secret, "{timestamp}.{body}"))>`

Verify in constant time and reject stale timestamps (e.g. `> 300s`).

---

## Post-Quantum Mode (FIPS 204)

By default, OpenSLO accepts both classical (`RS256`, `PS256`, `ES256`, `ES384`) and post-quantum (`ML-DSA-65`, `ML-DSA-87`) signatures. Once all OIDC clients issue ML-DSA tokens, enforce PQ-only mode:

```toml
allowed_algs = ["ML-DSA-65", "ML-DSA-87"]
require_pq = true
```

---

## Security Highlights

- Rejects embedded JWT key headers (`jwk`, `jku`, `x5u`, `x5c`) and unsupported `crit` headers.
- Enforces `typ: logout+jwt`, `iss`, `aud`, `sub`, `jti`, `iat`, `exp`, `nbf`, `events`, and forbids `nonce`.
- Atomic SQLite WAL transactions for JTI replay rejection, revocation recording, session deletion, and webhook outbox enqueuing.
- Non-root (`1001:1001`), read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, built-in `--healthcheck`.
- No redirects followed on outbound IdP/webhook calls; strict open-redirect protection.

Full documentation and configuration templates: https://github.com/samstill/OpenSLO
