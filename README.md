# OpenSLO

**OpenSLO** is a lightweight (~1–2 MiB RAM, ~4.5 MB stripped Rust binary) OpenID Connect **Single Logout (SLO) broker**, **JWT cookie guard**, and **forward-auth reverse proxy** — with native support for both classical (**RSA / ECDSA**) and post-quantum (**ML-DSA-65 / ML-DSA-87**, FIPS 204) signing algorithms.

It solves a common self-hosting problem: many apps support OIDC SSO login (and even auto-login), but **do not implement OIDC Back-Channel Logout** — so signing out of your identity provider leaves users logged in across apps.

## Architecture

```mermaid
flowchart LR
    IdP["OIDC Provider\n(Pocket ID, Authentik, etc.)"] -->|"POST /_sso/backchannel-logout\n(logout+jwt)"| OpenSLO["OpenSLO\n(Rust + SQLite WAL)"]
    OpenSLO -->|"HMAC-SHA256 webhook\n(durable retry outbox)"| AppA["Broker App\n(e.g. Seerr, ABS)"]
    User["Browser / Client"] -->|"HTTPS / WebSocket"| OpenSLO
    OpenSLO -->|"Guard mode:\nverify JWT & revocation"| GuardApp["Guard App\n(own OIDC login)"]
    OpenSLO -->|"Forward mode:\nPKCE S256 + identity headers"| FwdApp["Forward App\n(no native auth)"]
```

## Modes

| Mode | Purpose |
| --- | --- |
| **`broker`** | Accepts `POST /_sso/backchannel-logout`, validates the `logout+jwt` (with JTI replay protection), records global revocations in SQLite, and delivers HMAC-SHA256 signed revoke webhooks from a persistent retry outbox. |
| **`guard`** | Reverse-proxies an app that keeps its own OIDC login (including WebSockets). Verifies JWT cookies (supports prefix wildcards like `app_session_at*`), immediately blocks and clears revoked/invalid cookies, and optionally rewrites `logout_path` to trigger global logout + IdP `end_session_endpoint`. |
| **`forward`** | Owns the OIDC Authorization Code + PKCE (S256) flow, stores server-side sessions in SQLite, strips spoofable identity headers, enforces `allowed_groups`, and injects trusted identity headers upstream. |

## Highlights

- **Ultra-low footprint:** Single static-style Rust binary (`opt-level = "z"`, LTO, stripped, ~4.5 MB) running comfortably inside a **64 MiB** container (typically **~1.1 MiB** idle RAM).
- **Post-quantum ready:** Built-in pure-Rust **ML-DSA-65** and **ML-DSA-87** (FIPS 204) JWKS verification via `ml-dsa` alongside `RS256/384/512`, `PS256/384/512`, and `ES256/384`.
- **Zero hardcoded domains:** Every URL, hostname, client ID, and secret lives in environment variables / `config/config.toml`.
- **Reliable webhook delivery:** Transactional SQLite WAL outbox with exponential backoff (5s → 3600s, max 20 attempts) and immediate wake notification.
- **Streaming proxy + WebSockets:** Full HTTP/1.1 & HTTPS streaming reverse proxy with RFC 9110 hop-by-hop header stripping and bidirectional WebSocket tunneling.
- **Hardened defaults:** Non-root (`1001:1001`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, built-in `--healthcheck`, no redirects followed on IdP/webhook calls, strict JWT header policy (rejects `jwk`, `jku`, `x5u`, `x5c`, `crit`).

## Quick Start (Docker Compose)

Prebuilt multi-arch images (`linux/amd64`, `linux/arm64`) are published to Docker Hub and GHCR on every release tag:

```bash
docker pull samstill/openslo:latest
# or
docker pull ghcr.io/samstill/openslo:latest
```

Or build locally with Docker Compose:

```bash
git clone git@github.com:samstill/OpenSLO.git
cd OpenSLO

cp .env.example .env
chmod 600 .env
cp config/config.example.toml config/config.toml
mkdir -p data
```

Edit `.env` and `config/config.toml` with your issuer URL, client IDs, webhook secrets, and external networks, then build and start:

```bash
docker compose up -d --build
```

Verify health:

```bash
curl -s http://127.0.0.1:8088/_sso/health
# {"db":true,"status":"ok"}
```

## Endpoints

| Endpoint | Method | Description |
| --- | --- | --- |
| `/_sso/health`, `/healthz` | `GET` | Health status and SQLite ping (`200` / `503`). |
| `/_sso/backchannel-logout` | `POST` | OIDC Back-Channel Logout receiver (`logout_token` form field, 64 KiB cap). |
| `/_sso/start` | `GET` | Starts OIDC Authorization Code + PKCE (`S256`) login for `forward` apps. |
| `/_sso/callback` | `GET` | Completes OIDC login with single-use `state`, CSRF cookie, and `nonce` check. |
| `/_sso/logout` | `ANY` | Clears session, records global revocation, fans out webhooks, and redirects to IdP `end_session_endpoint`. |
| `/_sso/auth` | `GET` | Optional forward-auth subrequest endpoint (`200` with identity headers or `401`). |

Register `https://<your-openslo-host>/_sso/backchannel-logout` as the Back-Channel Logout URL in your OIDC provider.

## Webhook Signature Verification

Every `revoke_url` receives a JSON `POST`:

```http
Content-Type: application/json
X-SSO-Event: logout
X-SSO-Timestamp: 1766145000
X-SSO-Signature: sha256=<hex(HMAC-SHA256(revoke_secret, "{timestamp}.{body}"))>
```

```json
{
  "event": "logout",
  "sub": "<oidc-subject>",
  "sid": "<optional-session-id>",
  "logged_out_at": 1766145000,
  "source": "backchannel",
  "client_ids": ["..."]
}
```

Example verification in Python:

```python
import hashlib, hmac, time

def verify_revoke_signature(secret: str, ts: str, sig: str, raw_body: bytes) -> bool:
    if abs(time.time() - int(ts)) > 300:
        return False
    expected = "sha256=" + hmac.new(
        secret.encode(), ts.encode() + b"." + raw_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(sig.strip(), expected)
```

## Post-Quantum Mode

By default, OpenSLO accepts both classical and post-quantum signing algorithms:

```toml
allowed_algs = ["RS256", "PS256", "ES256", "ES384", "ML-DSA-65", "ML-DSA-87"]
require_pq = false
```

Once every client on your OIDC provider signs tokens with ML-DSA, enforce post-quantum verification exclusively:

```toml
allowed_algs = ["ML-DSA-65", "ML-DSA-87"]
require_pq = true
```

## Security Design

- Rejects JWTs containing embedded key parameters (`jwk`, `jku`, `x5u`, `x5c`) or unsupported `crit` headers.
- Validates `typ: logout+jwt`, `iss`, `aud`, `sub`, `jti`, `iat`, `exp`, `nbf`, `events`, and forbids `nonce` on back-channel logout tokens.
- Uses atomic SQLite transactions for JTI replay rejection, revocation recording, session deletion, and webhook enqueuing.
- Clamps `logged_out_at` to `token_iat.min(now)` so slight IdP clock skew does not block an immediate fresh login.
- Does not force JWKS refreshes when a signature is valid and only claims fail (prevents refresh amplification).
- Constant-time comparisons for OAuth `state`/CSRF and `nonce` checks; strict same-host redirect sanitization.
- Security headers on all gateway responses: `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.

## Development

```bash
cargo test
cargo build --release --locked
```

## License

[Apache-2.0](LICENSE)
