use crate::config::{AppConfig, AppMode, Config};
use crate::cookies::{
    append_set_cookie, build_clear_cookie, build_set_cookie, expand_clear_cookie_names, get_cookie,
    matching_cookies,
};
use crate::oidc::{
    claim_i64, claim_str, claim_string_list, truncate, unix_now, validate_logout_token,
    OidcProvider, VerifyOptions,
};
use crate::proxy::{error_response, is_websocket_upgrade, ProxyClient};
use crate::store::{SessionRow, Store};
use crate::webhook::WebhookDispatcher;
use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::header::{ACCEPT, CACHE_CONTROL, HOST, LOCATION};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{debug, info, warn};
use url::Url;

const MAX_BACKCHANNEL_BODY_BYTES: usize = 64 * 1024;
const AUTH_REQUEST_TTL_SECS: i64 = 600;
const CSRF_COOKIE_NAME: &str = "sso_csrf";

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub host_map: Arc<HashMap<String, usize>>,
    pub known_audiences: Arc<Vec<String>>,
    pub allowed_redirect_hosts: Arc<HashSet<String>>,
    pub store: Store,
    pub oidc: Arc<OidcProvider>,
    pub webhooks: WebhookDispatcher,
    pub proxy: ProxyClient,
}

impl AppState {
    pub fn new(config: Config, store: Store, oidc: OidcProvider, webhooks: WebhookDispatcher) -> Self {
        let host_map = config.host_map();
        let known_audiences: Vec<String> = config.known_audiences().into_iter().collect();
        let mut allowed_redirect_hosts = HashSet::new();
        let ext_host = config.external_host();
        if !ext_host.is_empty() {
            allowed_redirect_hosts.insert(ext_host);
        }
        for app in &config.apps {
            for h in &app.hosts {
                allowed_redirect_hosts.insert(h.to_ascii_lowercase());
            }
            if let Some(pu) = app.public_url.as_deref() {
                if let Ok(u) = Url::parse(pu) {
                    if let Some(h) = u.host_str() {
                        allowed_redirect_hosts.insert(h.to_ascii_lowercase());
                    }
                }
            }
        }
        Self {
            config: Arc::new(config),
            host_map: Arc::new(host_map),
            known_audiences: Arc::new(known_audiences),
            allowed_redirect_hosts: Arc::new(allowed_redirect_hosts),
            store,
            oidc: Arc::new(oidc),
            webhooks,
            proxy: ProxyClient::new(),
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/_sso/health", get(health))
        .route("/healthz", get(health))
        .route("/_sso/backchannel-logout", post(backchannel_logout))
        .route("/_sso/start", get(sso_start))
        .route("/_sso/callback", get(sso_callback))
        .route("/_sso/logout", any(sso_logout))
        .route("/_sso/auth", get(forward_auth_check))
        .fallback(route_proxy)
        .with_state(state)
}

async fn health(State(state): State<AppState>) -> Response {
    let db_ok = state.store.ping().await;
    let status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let mut resp = (
        status,
        Json(json!({
            "status": if db_ok { "ok" } else { "degraded" },
            "db": db_ok,
        })),
    )
        .into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

async fn backchannel_logout(State(state): State<AppState>, req: Request) -> Response {
    if state.known_audiences.is_empty() {
        warn!("back-channel logout called with no configured client_ids");
        return json_error(StatusCode::SERVICE_UNAVAILABLE, "no client audiences configured");
    }

    let body = match to_bytes(req.into_body(), MAX_BACKCHANNEL_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
    };

    let logout_token = match extract_form_field(&body, "logout_token") {
        Some(t) if !t.is_empty() => t,
        _ => return json_error(StatusCode::BAD_REQUEST, "missing logout_token"),
    };

    let opts = VerifyOptions::audiences(&state.known_audiences)
        .with_required_typ("logout+jwt")
        .with_require_iat(true);
    let verified = match state.oidc.verify_jwt(&logout_token, &opts).await {
        Ok(v) => v,
        Err(err) => {
            warn!(error = %err, "rejected invalid back-channel logout token");
            return json_error(StatusCode::BAD_REQUEST, "invalid logout_token");
        }
    };

    if let Err(err) = validate_logout_token(&verified.header, &verified.claims) {
        warn!(error = %err, "rejected non-compliant back-channel logout token");
        return json_error(StatusCode::BAD_REQUEST, "invalid logout_token claims");
    }

    let sub = match claim_str(&verified.claims, "sub") {
        Some(s) => s,
        None => return json_error(StatusCode::BAD_REQUEST, "missing sub"),
    };
    let jti = match claim_str(&verified.claims, "jti") {
        Some(s) => s,
        None => return json_error(StatusCode::BAD_REQUEST, "missing jti"),
    };
    let sid = claim_str(&verified.claims, "sid");
    let now = unix_now();
    let token_iat = claim_i64(&verified.claims, "iat").unwrap_or(now);
    // Clamp to `now` so slight IdP clock skew does not block an immediate fresh login.
    let logged_out_at = token_iat.min(now);
    let exp = claim_i64(&verified.claims, "exp").unwrap_or(now + 7200);
    let audiences = claim_string_list(&verified.claims, "aud");

    let jobs = state
        .webhooks
        .build_jobs(&state.config.apps, &sub, sid.as_deref(), logged_out_at, "backchannel");
    let job_count = jobs.len();

    match state
        .store
        .apply_backchannel(jti, exp, sub.clone(), sid, audiences, logged_out_at, jobs)
        .await
    {
        Ok(true) => {
            info!(
                alg = %verified.header.alg,
                webhooks = job_count,
                "processed back-channel logout"
            );
            if job_count > 0 {
                state.webhooks.wake();
            }
            let mut resp = (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response();
            apply_security_headers(resp.headers_mut());
            resp
        }
        Ok(false) => {
            debug!("ignored duplicate back-channel logout token (replayed jti)");
            let mut resp = (StatusCode::OK, Json(json!({ "status": "duplicate" }))).into_response();
            apply_security_headers(resp.headers_mut());
            resp
        }
        Err(err) => {
            warn!(error = %err, "failed to persist back-channel logout");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "storage error")
        }
    }
}

#[derive(Deserialize)]
struct StartQuery {
    #[serde(default)]
    rd: Option<String>,
}

async fn sso_start(State(state): State<AppState>, Query(query): Query<StartQuery>) -> Response {
    if !state.config.gateway_oidc_enabled() {
        return json_error(StatusCode::NOT_FOUND, "gateway OIDC login is not enabled");
    }
    let disco = match state.oidc.get_discovery().await {
        Ok(d) => d,
        Err(err) => {
            warn!(error = %err, "failed to fetch OIDC discovery");
            return json_error(StatusCode::BAD_GATEWAY, "OIDC provider unavailable");
        }
    };

    let state_tok = random_b64url(32);
    let nonce = random_b64url(32);
    let verifier = random_b64url(48);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let rd = sanitize_redirect(
        query.rd.as_deref(),
        &state.allowed_redirect_hosts,
        &state.config.server.external_url,
    );
    let expires_at = unix_now() + AUTH_REQUEST_TTL_SECS;

    if let Err(err) = state
        .store
        .create_auth_request(
            state_tok.clone(),
            nonce.clone(),
            verifier,
            rd,
            expires_at,
        )
        .await
    {
        warn!(error = %err, "failed to store auth request");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "storage error");
    }

    let redirect_uri = format!("{}/_sso/callback", state.config.server.external_url);
    let mut auth_url = match Url::parse(&disco.authorization_endpoint) {
        Ok(u) => u,
        Err(_) => return json_error(StatusCode::BAD_GATEWAY, "invalid authorization_endpoint"),
    };
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", state.oidc.client_id())
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", state.oidc.scopes())
        .append_pair("state", &state_tok)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");

    let mut cookies = Vec::new();
    if let Some(c) = build_set_cookie(
        CSRF_COOKIE_NAME,
        &state_tok,
        AUTH_REQUEST_TTL_SECS,
        "/_sso",
        None,
        state.config.server.secure_cookies,
        "Lax",
    ) {
        cookies.push(c);
    }
    redirect_response(StatusCode::FOUND, auth_url.as_str(), cookies)
}

#[derive(Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

async fn sso_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    if !state.config.gateway_oidc_enabled() {
        return json_error(StatusCode::NOT_FOUND, "gateway OIDC login is not enabled");
    }
    let clear_csrf = build_clear_cookie(
        CSRF_COOKIE_NAME,
        "/_sso",
        None,
        state.config.server.secure_cookies,
    )
    .into_iter()
    .collect::<Vec<_>>();

    if let Some(err) = query.error {
        warn!(oauth_error = %truncate(&err, 120), "OIDC provider returned error");
        return error_with_cookies(
            StatusCode::BAD_REQUEST,
            "Authentication was rejected by provider",
            clear_csrf,
        );
    }

    let (Some(code), Some(state_tok)) = (query.code, query.state) else {
        return error_with_cookies(
            StatusCode::BAD_REQUEST,
            "Missing code or state",
            clear_csrf,
        );
    };

    let Some(csrf_cookie) = get_cookie(&headers, CSRF_COOKIE_NAME) else {
        return error_with_cookies(StatusCode::FORBIDDEN, "Missing CSRF cookie", clear_csrf);
    };
    if !ct_eq(csrf_cookie.as_bytes(), state_tok.as_bytes()) {
        return error_with_cookies(StatusCode::FORBIDDEN, "CSRF mismatch", clear_csrf);
    }

    let auth_req = match state.store.take_auth_request(state_tok).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return error_with_cookies(
                StatusCode::BAD_REQUEST,
                "Invalid or expired login state",
                clear_csrf,
            );
        }
        Err(err) => {
            warn!(error = %err, "failed to load auth request");
            return error_with_cookies(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Storage error",
                clear_csrf,
            );
        }
    };

    let now = unix_now();
    if auth_req.expires_at < now {
        return error_with_cookies(StatusCode::BAD_REQUEST, "Login state expired", clear_csrf);
    }

    let redirect_uri = format!("{}/_sso/callback", state.config.server.external_url);
    let tokens = match state
        .oidc
        .exchange_code(&code, &redirect_uri, &auth_req.verifier)
        .await
    {
        Ok(t) => t,
        Err(err) => {
            warn!(error = %err, "OIDC token exchange failed");
            return error_with_cookies(
                StatusCode::BAD_GATEWAY,
                "Token exchange failed",
                clear_csrf,
            );
        }
    };

    let Some(id_token) = tokens.id_token.filter(|s| !s.is_empty()) else {
        return error_with_cookies(
            StatusCode::BAD_GATEWAY,
            "Token response missing id_token",
            clear_csrf,
        );
    };

    let expected_aud = [state.oidc.client_id().to_string()];
    let opts = VerifyOptions::audiences(&expected_aud);
    let verified = match state.oidc.verify_jwt(&id_token, &opts).await {
        Ok(v) => v,
        Err(err) => {
            warn!(error = %err, "OIDC id_token verification failed");
            return error_with_cookies(
                StatusCode::UNAUTHORIZED,
                "Invalid ID token",
                clear_csrf,
            );
        }
    };

    let token_nonce = claim_str(&verified.claims, "nonce").unwrap_or_default();
    if !ct_eq(token_nonce.as_bytes(), auth_req.nonce.as_bytes()) {
        return error_with_cookies(StatusCode::UNAUTHORIZED, "ID token nonce mismatch", clear_csrf);
    }

    let Some(sub) = claim_str(&verified.claims, "sub") else {
        return error_with_cookies(StatusCode::UNAUTHORIZED, "ID token missing sub", clear_csrf);
    };
    let sid = claim_str(&verified.claims, "sid");
    let mut email = claim_str(&verified.claims, "email");
    let mut name = claim_str(&verified.claims, "name");
    let mut username = claim_str(&verified.claims, "preferred_username");
    let mut groups = claim_string_list(&verified.claims, "groups");

    if (groups.is_empty() || email.is_none()) && tokens.access_token.is_some() {
        if let Ok(info) = state
            .oidc
            .fetch_userinfo(tokens.access_token.as_deref().unwrap_or_default())
            .await
        {
            if email.is_none() {
                email = claim_str(&info, "email");
            }
            if name.is_none() {
                name = claim_str(&info, "name");
            }
            if username.is_none() {
                username = claim_str(&info, "preferred_username");
            }
            if groups.is_empty() {
                groups = claim_string_list(&info, "groups");
            }
        }
    }
    let groups_lower: Vec<String> = groups.into_iter().map(|g| g.to_ascii_lowercase()).collect();

    // Enforce target app allowed_groups right at login when redirecting to a forward app.
    if let Some(target_app) = find_app_for_url(&state, &auth_req.rd) {
        if !group_allowed(target_app, &groups_lower) {
            return error_with_cookies(StatusCode::FORBIDDEN, "Access denied", clear_csrf);
        }
    }

    let issued_at = claim_i64(&verified.claims, "iat").unwrap_or(now).min(now);
    let session_id = random_b64url(32);
    let ttl = state.config.server.session_ttl_secs;
    let session = SessionRow {
        id: session_id.clone(),
        sub,
        sid,
        email,
        name,
        username,
        groups: groups_lower,
        client_id: state.oidc.client_id().to_string(),
        issued_at,
        expires_at: now.saturating_add(ttl),
        id_token: Some(id_token),
    };

    if let Err(err) = state.store.create_session(session).await {
        warn!(error = %err, "failed to create gateway session");
        return error_with_cookies(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Storage error",
            clear_csrf,
        );
    }

    let mut cookies = clear_csrf;
    if let Some(c) = build_set_cookie(
        &state.config.server.cookie_name,
        &session_id,
        ttl,
        "/",
        state.config.server.cookie_domain.as_deref(),
        state.config.server.secure_cookies,
        "Lax",
    ) {
        cookies.push(c);
    }
    redirect_response(StatusCode::FOUND, &auth_req.rd, cookies)
}

#[derive(Deserialize)]
struct LogoutQuery {
    #[serde(default)]
    rd: Option<String>,
    #[serde(default)]
    next: Option<String>,
}

async fn sso_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LogoutQuery>,
) -> Response {
    let host = extract_host(&headers);
    let app = state.host_map.get(&host).map(|&i| &state.config.apps[i]);
    let now = unix_now();

    let mut id_token_hint: Option<String> = None;
    let mut sub_to_revoke: Option<String> = None;
    let mut sid_to_revoke: Option<String> = None;

    if let Some(session_id) = get_cookie(&headers, &state.config.server.cookie_name) {
        if let Ok(Some(sess)) = state.store.get_session(session_id.clone()).await {
            sub_to_revoke = Some(sess.sub);
            sid_to_revoke = sess.sid;
            id_token_hint = sess.id_token;
        }
        let _ = state.store.delete_session(session_id).await;
    }

    if let Some(sub) = sub_to_revoke {
        let jobs = state.webhooks.build_jobs(
            &state.config.apps,
            &sub,
            sid_to_revoke.as_deref(),
            now,
            "frontchannel",
        );
        let wake = !jobs.is_empty();
        let audiences: Vec<String> = state.known_audiences.iter().cloned().collect();
        if let Err(err) = state
            .store
            .apply_logout(None, None, sub, sid_to_revoke, audiences, now, jobs)
            .await
        {
            warn!(error = %err, "failed to record front-channel logout");
        } else if wake {
            state.webhooks.wake();
        }
    }

    let mut cookies = Vec::new();
    if let Some(c) = build_clear_cookie(
        &state.config.server.cookie_name,
        "/",
        state.config.server.cookie_domain.as_deref(),
        state.config.server.secure_cookies,
    ) {
        cookies.push(c);
    }
    if let Some(app) = app {
        for name in expand_clear_cookie_names(&headers, &app.clear_cookies) {
            if let Some(c) = build_clear_cookie(&name, "/", None, state.config.server.secure_cookies)
            {
                cookies.push(c);
            }
        }
    }

    let default_return = app
        .and_then(|a| {
            a.post_logout_redirect_uri
                .clone()
                .or_else(|| a.public_url.clone())
        })
        .unwrap_or_else(|| state.config.server.external_url.clone());

    let requested = query.rd.as_deref().or(query.next.as_deref());
    let post_logout = match requested {
        Some(_) => sanitize_redirect(requested, &state.allowed_redirect_hosts, &default_return),
        None => default_return,
    };

    let client_id_hint = app
        .and_then(|a| a.client_ids.first().map(String::as_str))
        .or_else(|| state.config.gateway_oidc_enabled().then_some(state.oidc.client_id()));

    let target = state
        .oidc
        .end_session_url(
            id_token_hint.as_deref(),
            Some(&post_logout),
            client_id_hint,
            None,
        )
        .await
        .unwrap_or(post_logout);

    redirect_response(StatusCode::SEE_OTHER, &target, cookies)
}

async fn forward_auth_check(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let host = extract_forwarded_host(&headers);
    let app = state.host_map.get(&host).map(|&i| &state.config.apps[i]);
    match validate_gateway_session(&state, &headers).await {
        Some(sess) => {
            if let Some(app) = app {
                if !group_allowed(app, &sess.groups) {
                    return json_error(StatusCode::FORBIDDEN, "forbidden");
                }
            }
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::OK;
            apply_security_headers(resp.headers_mut());
            if let Some(app) = app {
                for (k, v) in build_identity_headers(app, &sess) {
                    if let (Ok(hn), Ok(hv)) = (
                        http::header::HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_str(&v),
                    ) {
                        resp.headers_mut().insert(hn, hv);
                    }
                }
            }
            resp
        }
        None => json_error(StatusCode::UNAUTHORIZED, "unauthorized"),
    }
}

async fn route_proxy(State(state): State<AppState>, req: Request) -> Response {
    let peer_addr = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let host = extract_host(req.headers());
    let Some(&app_idx) = state.host_map.get(&host) else {
        return json_error(StatusCode::NOT_FOUND, "unknown host");
    };
    let app = &state.config.apps[app_idx];
    let proto = determine_forwarded_proto(req.headers(), state.config.server.secure_cookies);

    match app.mode {
        AppMode::Broker => json_error(StatusCode::NOT_FOUND, "not a proxied host"),
        AppMode::Forward => handle_forward_app(&state, app, req, &host, &proto, peer_addr).await,
        AppMode::Guard => handle_guard_app(&state, app, req, &host, &proto, peer_addr).await,
    }
}

async fn handle_forward_app(
    state: &AppState,
    app: &AppConfig,
    req: Request,
    host: &str,
    proto: &str,
    peer_addr: Option<SocketAddr>,
) -> Response {
    let path = req.uri().path();
    if path_matches_any(path, &app.bypass_paths) {
        return state
            .proxy
            .forward(req, app, host, proto, peer_addr, &[], true, Vec::new())
            .await;
    }

    let Some(sess) = validate_gateway_session(state, req.headers()).await else {
        let mut clear = Vec::new();
        if get_cookie(req.headers(), &state.config.server.cookie_name).is_some() {
            if let Some(c) = build_clear_cookie(
                &state.config.server.cookie_name,
                "/",
                state.config.server.cookie_domain.as_deref(),
                state.config.server.secure_cookies,
            ) {
                clear.push(c);
            }
        }
        if is_browser_navigation(req.method(), req.headers()) && state.config.gateway_oidc_enabled()
        {
            let pq = req
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/");
            let full = format!("{proto}://{host}{pq}");
            let mut start = format!("{}/_sso/start", state.config.server.external_url);
            if let Ok(mut u) = Url::parse(&start) {
                u.query_pairs_mut().append_pair("rd", &full);
                start = u.to_string();
            }
            return redirect_response(StatusCode::FOUND, &start, clear);
        }
        return error_with_cookies(StatusCode::UNAUTHORIZED, "Authentication required", clear);
    };

    if !group_allowed(app, &sess.groups) {
        return json_error(StatusCode::FORBIDDEN, "Forbidden");
    }

    let injected = build_identity_headers(app, &sess);
    state
        .proxy
        .forward(req, app, host, proto, peer_addr, &injected, true, Vec::new())
        .await
}

async fn handle_guard_app(
    state: &AppState,
    app: &AppConfig,
    req: Request,
    host: &str,
    proto: &str,
    peer_addr: Option<SocketAddr>,
) -> Response {
    let path = req.uri().path();

    // Intercept app logout path so signing out in the app chains to IdP end-session + global logout.
    if app.rewrite_logout && path == app.logout_path {
        return handle_guard_logout(state, app, req.headers()).await;
    }

    if path_matches_any(path, &app.effective_bypass_paths) {
        return state
            .proxy
            .forward(req, app, host, proto, peer_addr, &[], false, Vec::new())
            .await;
    }

    let jwt_cookies = matching_cookies(req.headers(), &app.jwt_cookies);
    if jwt_cookies.is_empty() {
        return state
            .proxy
            .forward(req, app, host, proto, peer_addr, &[], false, Vec::new())
            .await;
    }

    let expected_aud = app.effective_jwt_audience.as_deref().unwrap_or_default();
    let aud_slice = [expected_aud.to_string()];
    let opts = VerifyOptions::audiences(&aud_slice);

    for (cookie_name, cookie_val) in &jwt_cookies {
        let verified = match state.oidc.verify_jwt(cookie_val, &opts).await {
            Ok(v) => v,
            Err(err) => {
                debug!(
                    app = %app.name,
                    cookie = %cookie_name,
                    error = %err,
                    "guard rejected invalid/expired JWT cookie"
                );
                return reject_guard_session(state, app, req.method(), req.headers());
            }
        };

        let Some(sub) = claim_str(&verified.claims, "sub") else {
            return reject_guard_session(state, app, req.method(), req.headers());
        };
        let sid = claim_str(&verified.claims, "sid");
        let iat = claim_i64(&verified.claims, "iat").unwrap_or(0);

        match state
            .store
            .is_revoked(sub, expected_aud.to_string(), sid, iat)
            .await
        {
            Ok(true) => {
                info!(app = %app.name, "blocked request carrying revoked JWT cookie");
                return reject_guard_session(state, app, req.method(), req.headers());
            }
            Ok(false) => {}
            Err(err) => {
                warn!(app = %app.name, error = %err, "revocation lookup failed");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "revocation check failed");
            }
        }
    }

    state
        .proxy
        .forward(req, app, host, proto, peer_addr, &[], false, Vec::new())
        .await
}

async fn handle_guard_logout(state: &AppState, app: &AppConfig, headers: &HeaderMap) -> Response {
    let jwt_cookies = matching_cookies(headers, &app.jwt_cookies);
    let mut id_token_hint: Option<String> = None;
    let now = unix_now();

    let expected_aud = app.effective_jwt_audience.as_deref().unwrap_or_default();
    let aud_slice = [expected_aud.to_string()];
    let mut opts = VerifyOptions::audiences(&aud_slice);
    // Still honor logout revocation for recently-expired cookies only if signature is valid.
    opts.validate_exp = false;

    for (_, value) in &jwt_cookies {
        if id_token_hint.is_none() && value.split('.').count() == 3 {
            id_token_hint = Some(value.clone());
        }
        // Only record a global revocation when the JWT signature and audience cryptographically verify.
        if let Ok(verified) = state.oidc.verify_jwt(value, &opts).await {
            if let Some(sub) = claim_str(&verified.claims, "sub") {
                let sid = claim_str(&verified.claims, "sid");
                let jobs = state.webhooks.build_jobs(
                    &state.config.apps,
                    &sub,
                    sid.as_deref(),
                    now,
                    &format!("guard:{}", app.name),
                );
                let wake = !jobs.is_empty();
                let audiences: Vec<String> = state.known_audiences.iter().cloned().collect();
                if state
                    .store
                    .apply_logout(None, None, sub, sid, audiences, now, jobs)
                    .await
                    .is_ok()
                    && wake
                {
                    state.webhooks.wake();
                }
                break;
            }
        }
    }

    let clear_cookies = guard_clear_cookies(state, app, headers);
    let post_logout = app
        .post_logout_redirect_uri
        .clone()
        .or_else(|| {
            app.public_url.as_deref().map(|pu| {
                format!("{}{}", pu.trim_end_matches('/'), app.login_path)
            })
        })
        .unwrap_or_else(|| app.login_path.clone());

    let client_id_hint = app.client_ids.first().map(String::as_str);
    let target = state
        .oidc
        .end_session_url(
            id_token_hint.as_deref(),
            Some(&post_logout),
            client_id_hint,
            None,
        )
        .await
        .unwrap_or(post_logout);

    redirect_response(StatusCode::SEE_OTHER, &target, clear_cookies)
}

fn reject_guard_session(
    state: &AppState,
    app: &AppConfig,
    method: &Method,
    headers: &HeaderMap,
) -> Response {
    let clear = guard_clear_cookies(state, app, headers);
    if is_browser_navigation(method, headers) {
        let target = app
            .revoked_redirect
            .as_deref()
            .unwrap_or(app.login_path.as_str());
        redirect_response(StatusCode::FOUND, target, clear)
    } else {
        error_with_cookies(StatusCode::UNAUTHORIZED, "Session revoked", clear)
    }
}

fn guard_clear_cookies(state: &AppState, app: &AppConfig, headers: &HeaderMap) -> Vec<HeaderValue> {
    let mut patterns = app.clear_cookies.clone();
    for p in &app.jwt_cookies {
        if !patterns.contains(p) {
            patterns.push(p.clone());
        }
    }
    expand_clear_cookie_names(headers, &patterns)
        .into_iter()
        .filter_map(|name| build_clear_cookie(&name, "/", None, state.config.server.secure_cookies))
        .collect()
}

async fn validate_gateway_session(state: &AppState, headers: &HeaderMap) -> Option<SessionRow> {
    let sid = get_cookie(headers, &state.config.server.cookie_name)?;
    let sess = state.store.get_session(sid.clone()).await.ok()??;
    if sess.expires_at <= unix_now() {
        let _ = state.store.delete_session(sid).await;
        return None;
    }
    let revoked = state
        .store
        .is_revoked(
            sess.sub.clone(),
            sess.client_id.clone(),
            sess.sid.clone(),
            sess.issued_at,
        )
        .await
        .unwrap_or(true);
    if revoked {
        let _ = state.store.delete_session(sid).await;
        return None;
    }
    Some(sess)
}

fn build_identity_headers(app: &AppConfig, sess: &SessionRow) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let user_val = sess
        .username
        .as_deref()
        .or(sess.email.as_deref())
        .unwrap_or(sess.sub.as_str());
    for h in &app.headers.user {
        out.push((h.clone(), user_val.to_string()));
    }
    if let Some(email) = &sess.email {
        for h in &app.headers.email {
            out.push((h.clone(), email.clone()));
        }
    }
    for h in &app.headers.sub {
        out.push((h.clone(), sess.sub.clone()));
    }
    if !sess.groups.is_empty() {
        let joined = sess.groups.join(",");
        for h in &app.headers.groups {
            out.push((h.clone(), joined.clone()));
        }
    }
    if let Some(name) = &sess.name {
        for h in &app.headers.name {
            out.push((h.clone(), name.clone()));
        }
    }
    out
}

fn group_allowed(app: &AppConfig, user_groups: &[String]) -> bool {
    if app.allowed_groups.is_empty() {
        return true;
    }
    app.allowed_groups
        .iter()
        .any(|req| user_groups.iter().any(|g| g.eq_ignore_ascii_case(req)))
}

fn find_app_for_url<'a>(state: &'a AppState, url: &str) -> Option<&'a AppConfig> {
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let &idx = state.host_map.get(&host)?;
    Some(&state.config.apps[idx])
}

fn path_matches_any(path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| {
        if p.ends_with('/') {
            path.starts_with(p.as_str())
        } else {
            path == p || path.starts_with(&format!("{p}/")) || path.starts_with(p.as_str())
        }
    })
}

fn is_browser_navigation(method: &Method, headers: &HeaderMap) -> bool {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }
    if is_websocket_upgrade(headers) {
        return false;
    }
    headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html") || a.contains("application/xhtml+xml"))
}

fn extract_host(headers: &HeaderMap) -> String {
    headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(normalize_host)
        .unwrap_or_default()
}

fn extract_forwarded_host(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(normalize_host)
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| extract_host(headers))
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ipv6, _)) = rest.split_once(']') {
            return format!("[{ipv6}]");
        }
    }
    trimmed
        .split(':')
        .next()
        .unwrap_or_default()
        .to_string()
}

fn determine_forwarded_proto(headers: &HeaderMap, default_secure: bool) -> String {
    if let Some(proto) = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_ascii_lowercase())
    {
        if proto == "https" || proto == "http" {
            return proto;
        }
    }
    if default_secure {
        "https".into()
    } else {
        "http".into()
    }
}

fn sanitize_redirect(
    candidate: Option<&str>,
    allowed_hosts: &HashSet<String>,
    fallback: &str,
) -> String {
    let Some(raw) = candidate.map(str::trim).filter(|s| !s.is_empty()) else {
        return fallback.to_string();
    };
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return fallback.to_string();
    }
    if raw.starts_with('/') && !raw.starts_with("//") && !raw.starts_with("/\\") {
        return raw.to_string();
    }
    if let Ok(parsed) = Url::parse(raw) {
        if matches!(parsed.scheme(), "http" | "https") {
            if let Some(host) = parsed.host_str() {
                if allowed_hosts.contains(&host.to_ascii_lowercase()) {
                    return parsed.to_string();
                }
            }
        }
    }
    fallback.to_string()
}

fn extract_form_field(body: &[u8], key: &str) -> Option<String> {
    url::form_urlencoded::parse(body)
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn random_b64url(len: usize) -> String {
    let mut buf = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
}

fn redirect_response(
    status: StatusCode,
    location: &str,
    cookies: Vec<HeaderValue>,
) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    apply_security_headers(resp.headers_mut());
    if let Ok(loc) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(LOCATION, loc);
    }
    for cookie in cookies {
        append_set_cookie(resp.headers_mut(), cookie);
    }
    resp
}

fn json_error(status: StatusCode, message: &str) -> Response {
    let mut resp = (status, Json(json!({ "error": message }))).into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

fn error_with_cookies(status: StatusCode, message: &str, cookies: Vec<HeaderValue>) -> Response {
    let mut resp = error_response(status, message);
    apply_security_headers(resp.headers_mut());
    for cookie in cookies {
        append_set_cookie(resp.headers_mut(), cookie);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_redirect_prevents_open_redirects() {
        let mut allowed = HashSet::new();
        allowed.insert("chat.example.com".into());
        allowed.insert("sso.example.com".into());

        assert_eq!(
            sanitize_redirect(Some("/dashboard?tab=1"), &allowed, "https://sso.example.com"),
            "/dashboard?tab=1"
        );
        assert_eq!(
            sanitize_redirect(Some("https://chat.example.com/"), &allowed, "https://sso.example.com"),
            "https://chat.example.com/"
        );
        assert_eq!(
            sanitize_redirect(Some("https://evil.example/"), &allowed, "https://sso.example.com"),
            "https://sso.example.com"
        );
        assert_eq!(
            sanitize_redirect(Some("//evil.example/path"), &allowed, "https://sso.example.com"),
            "https://sso.example.com"
        );
        assert_eq!(
            sanitize_redirect(Some("javascript:alert(1)"), &allowed, "https://sso.example.com"),
            "https://sso.example.com"
        );
        assert_eq!(
            sanitize_redirect(Some("/ok\r\nSet-Cookie: evil=1"), &allowed, "https://sso.example.com"),
            "https://sso.example.com"
        );
    }

    #[test]
    fn normalize_host_strips_port_and_handles_ipv6() {
        assert_eq!(normalize_host("Chat.Example.COM:8080"), "chat.example.com");
        assert_eq!(normalize_host("[::1]:8080"), "[::1]");
    }

    #[test]
    fn constant_time_compare_works() {
        assert!(ct_eq(b"abc123", b"abc123"));
        assert!(!ct_eq(b"abc123", b"abc124"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn extracts_form_field() {
        let body = b"foo=bar&logout_token=aaa.bbb.ccc&x=1";
        assert_eq!(
            extract_form_field(body, "logout_token").as_deref(),
            Some("aaa.bbb.ccc")
        );
        assert_eq!(extract_form_field(body, "missing"), None);
    }

    #[tokio::test]
    async fn end_to_end_mldsa65_backchannel_guard_and_webhook() {
        use crate::webhook::sign_payload;
        use ml_dsa::{Generate, Keypair, MlDsa65, Signer, SigningKey};
        use tokio::net::TcpListener;
        use tokio::sync::Mutex as TokioMutex;

        // 1. Generate a real post-quantum ML-DSA-65 signing keypair for the mock IdP.
        let sk = SigningKey::<MlDsa65>::generate();
        let pub_b64 = URL_SAFE_NO_PAD.encode(sk.verifying_key().encode().as_slice());

        // 2. Start mock OIDC IdP (discovery + JWKS + end-session).
        let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp_addr = idp_listener.local_addr().unwrap();
        let idp_url = format!("http://{idp_addr}");
        let idp_url_clone = idp_url.clone();
        let idp_router = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let u = idp_url_clone.clone();
                    async move {
                        Json(json!({
                            "issuer": u,
                            "authorization_endpoint": format!("{u}/authorize"),
                            "token_endpoint": format!("{u}/token"),
                            "jwks_uri": format!("{u}/jwks"),
                            "end_session_endpoint": format!("{u}/end-session")
                        }))
                    }
                }),
            )
            .route(
                "/jwks",
                get(move || {
                    let pub_k = pub_b64.clone();
                    async move {
                        Json(json!({
                            "keys": [{
                                "kty": "AKP",
                                "alg": "ML-DSA-65",
                                "kid": "pq-test-1",
                                "use": "sig",
                                "pub": pub_k
                            }]
                        }))
                    }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(idp_listener, idp_router).await;
        });

        // 3. Start mock protected upstream for guard mode.
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_router = Router::new().fallback(|req: Request| async move {
            let spoof = req
                .headers()
                .get("x-auth-request-user")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none")
                .to_string();
            Json(json!({ "ok": true, "path": req.uri().path(), "x_user": spoof }))
        });
        tokio::spawn(async move {
            let _ = axum::serve(up_listener, up_router).await;
        });

        // 4. Start mock webhook receiver and record headers + body.
        let received = Arc::new(TokioMutex::new(Vec::<(String, String, String)>::new()));
        let rec_clone = received.clone();
        let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wh_addr = wh_listener.local_addr().unwrap();
        let wh_router = Router::new().route(
            "/revoke",
            post(move |headers: HeaderMap, body: String| {
                let rec = rec_clone.clone();
                async move {
                    let ts = headers
                        .get("x-sso-timestamp")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let sig = headers
                        .get("x-sso-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    rec.lock().await.push((ts, sig, body));
                    StatusCode::OK
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(wh_listener, wh_router).await;
        });

        // 5. Build gateway configured with require_pq = true!
        let mut cfg: Config = toml::from_str(&format!(
            r#"
[server]
listen = "127.0.0.1:0"
external_url = "https://sso.test.local"
database = "/tmp/unused.db"
secure_cookies = false

[oidc]
issuer = "{idp_url}"
client_id = "gw-client"
allowed_algs = ["ML-DSA-65"]
require_pq = true

[[apps]]
name = "chat"
hosts = ["chat.test.local"]
mode = "guard"
upstream = "http://{up_addr}"
client_ids = ["chat-client"]
jwt_cookies = ["hermes_session_at*"]
clear_cookies = ["hermes_session_at*", "hermes_session_rt*"]
rewrite_logout = true
logout_path = "/auth/logout"
login_path = "/login"
public_url = "https://chat.test.local"

[[apps]]
name = "seerr"
mode = "broker"
client_ids = ["seerr-client"]
revoke_url = "http://{wh_addr}/revoke"
revoke_secret = "webhook-secret-123"
"#
        ))
        .unwrap();
        cfg.normalize().unwrap();

        let store = Store::open_in_memory().unwrap();
        let oidc = OidcProvider::new(
            &cfg.oidc.issuer,
            &cfg.oidc.client_id,
            &cfg.oidc.client_secret,
            &cfg.oidc.scopes,
            cfg.server.clock_leeway_secs,
            &cfg.oidc.allowed_algs,
            cfg.oidc.require_pq,
        )
        .unwrap();
        let webhooks = WebhookDispatcher::new(store.clone(), &cfg.apps).unwrap();
        let state = AppState::new(cfg, store.clone(), oidc, webhooks.clone());
        let app = build_router(state);

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(gw_listener, app).await;
        });

        let sign_jwt = |header: serde_json::Value, claims: serde_json::Value| -> String {
            let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
            let input = format!("{h}.{p}");
            let sig = sk.sign(input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.encode().as_slice()))
        };

        let now = unix_now();
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // A. Valid ML-DSA-65 session cookie proxies through guard app.
        let user_jwt = sign_jwt(
            json!({"alg": "ML-DSA-65", "kid": "pq-test-1", "typ": "JWT"}),
            json!({
                "iss": idp_url,
                "sub": "alice",
                "sid": "sid-1",
                "aud": "chat-client",
                "iat": now - 10,
                "exp": now + 600
            }),
        );
        let r = http
            .get(format!("http://{gw_addr}/api/me"))
            .header("Host", "chat.test.local")
            .header(
                "Cookie",
                format!("hermes_session_at_gw={user_jwt}; hermes_session_rt_gw=rt"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // B. Seed a gateway session issued before logout to prove it gets dropped atomically.
        store
            .create_session(SessionRow {
                id: "gw-sess-1".into(),
                sub: "alice".into(),
                sid: Some("sid-1".into()),
                email: Some("alice@test.local".into()),
                name: None,
                username: Some("alice".into()),
                groups: vec![],
                client_id: "gw-client".into(),
                issued_at: now - 10,
                expires_at: now + 3600,
                id_token: None,
            })
            .await
            .unwrap();

        // C. Reject logout token with forbidden nonce.
        let bad_logout = sign_jwt(
            json!({"alg": "ML-DSA-65", "kid": "pq-test-1", "typ": "logout+jwt"}),
            json!({
                "iss": idp_url,
                "sub": "alice",
                "aud": "seerr-client",
                "jti": "jti-bad",
                "nonce": "forbidden",
                "iat": now - 1,
                "exp": now + 120,
                "events": {"http://schemas.openid.net/event/backchannel-logout": {}}
            }),
        );
        let r = http
            .post(format!("http://{gw_addr}/_sso/backchannel-logout"))
            .form(&[("logout_token", bad_logout)])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // D. Valid ML-DSA-65 back-channel logout succeeds.
        let good_logout = sign_jwt(
            json!({"alg": "ML-DSA-65", "kid": "pq-test-1", "typ": "logout+jwt"}),
            json!({
                "iss": idp_url,
                "sub": "alice",
                "sid": "sid-1",
                "aud": "seerr-client",
                "jti": "jti-good-1",
                "iat": now - 1,
                "exp": now + 120,
                "events": {"http://schemas.openid.net/event/backchannel-logout": {}}
            }),
        );
        let r = http
            .post(format!("http://{gw_addr}/_sso/backchannel-logout"))
            .form(&[("logout_token", good_logout.clone())])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["status"], "ok");

        // E. Replay of same JTI returns duplicate and queues no extra webhook.
        let r = http
            .post(format!("http://{gw_addr}/_sso/backchannel-logout"))
            .form(&[("logout_token", good_logout)])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["status"], "duplicate");

        // F. Gateway session was dropped atomically.
        assert!(store.get_session("gw-sess-1".into()).await.unwrap().is_none());

        // G. Guard immediately blocks revoked cookie & clears wildcarded cookies!
        let r = http
            .get(format!("http://{gw_addr}/api/me"))
            .header("Host", "chat.test.local")
            .header(
                "Cookie",
                format!("hermes_session_at_gw={user_jwt}; hermes_session_rt_gw=rt"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let set_cookies: Vec<String> = r
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(set_cookies.iter().any(|c| c.starts_with("hermes_session_at_gw=;")));
        assert!(set_cookies.iter().any(|c| c.starts_with("hermes_session_rt_gw=;")));

        // H. Flush webhook outbox and verify HMAC-SHA256 signature.
        webhooks.flush_due().await.unwrap();
        let calls = received.lock().await;
        assert_eq!(calls.len(), 1);
        let (ts, sig, payload) = &calls[0];
        assert_eq!(sig, &sign_payload("webhook-secret-123", ts, payload));
        let parsed: serde_json::Value = serde_json::from_str(payload).unwrap();
        assert_eq!(parsed["sub"], "alice");
        assert_eq!(parsed["sid"], "sid-1");
        assert_eq!(parsed["event"], "logout");

        // I. Guard logout rewrite redirects to IdP end-session and clears cookies.
        let r = http
            .get(format!("http://{gw_addr}/auth/logout"))
            .header("Host", "chat.test.local")
            .header(
                "Cookie",
                format!("hermes_session_at_gw={user_jwt}; hermes_session_rt_gw=rt"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let loc = r.headers().get(LOCATION).unwrap().to_str().unwrap();
        assert!(loc.starts_with(&format!("{idp_url}/end-session")));
        assert!(loc.contains("id_token_hint="));
        assert!(loc.contains("post_logout_redirect_uri="));
    }
}
