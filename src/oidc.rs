use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::crypto::verify as verify_signature;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk};
use jsonwebtoken::{Algorithm, DecodingKey};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa65, MlDsa87, Signature as MlDsaSignature, Verifier as MlDsaVerifier,
    VerifyingKey as MlDsaVerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use url::Url;

const DISCOVERY_TTL: Duration = Duration::from_secs(3600);
const JWKS_TTL: Duration = Duration::from_secs(300);
const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

pub const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    #[serde(default)]
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenResponse {
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub token_type: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JwtHeader {
    pub alg: String,
    pub kid: Option<String>,
    pub typ: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedToken {
    pub header: JwtHeader,
    pub claims: Value,
}

#[derive(Clone)]
pub struct VerifyOptions<'a> {
    /// When set, the token must carry a matching `aud` claim.
    pub expected_audiences: Option<&'a [String]>,
    pub validate_exp: bool,
    pub leeway: Option<u64>,
    pub require_iat: bool,
    /// When set, the JWS `typ` header must match this value (case-insensitive).
    pub required_typ: Option<&'a str>,
}

impl<'a> VerifyOptions<'a> {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self {
            expected_audiences: None,
            validate_exp: true,
            leeway: None,
            require_iat: false,
            required_typ: None,
        }
    }

    #[allow(dead_code)]
    pub fn id_token() -> Self {
        Self::new()
    }

    pub fn audiences(audiences: &'a [String]) -> Self {
        Self {
            expected_audiences: Some(audiences),
            validate_exp: true,
            leeway: None,
            require_iat: false,
            required_typ: None,
        }
    }

    pub fn with_required_typ(mut self, typ: &'a str) -> Self {
        self.required_typ = Some(typ);
        self
    }

    pub fn with_require_iat(mut self, require: bool) -> Self {
        self.require_iat = require;
        self
    }
}

struct Cache<T> {
    value: Option<T>,
    fetched_at: Option<Instant>,
}

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Self {
            value: None,
            fetched_at: None,
        }
    }
}

impl<T> Cache<T> {
    fn age(&self) -> Option<Duration> {
        self.fetched_at.map(|t| t.elapsed())
    }
}

#[derive(Clone)]
enum VerificationKey {
    Classical {
        jwk: Jwk,
        kid: Option<String>,
        alg: Option<String>,
    },
    MlDsa65 {
        kid: Option<String>,
        key: MlDsaVerifyingKey<MlDsa65>,
    },
    MlDsa87 {
        kid: Option<String>,
        key: MlDsaVerifyingKey<MlDsa87>,
    },
}

impl VerificationKey {
    fn kid(&self) -> Option<&str> {
        match self {
            Self::Classical { kid, .. } | Self::MlDsa65 { kid, .. } | Self::MlDsa87 { kid, .. } => {
                kid.as_deref()
            }
        }
    }

    fn matches_alg(&self, alg: &str) -> bool {
        match self {
            Self::Classical { jwk, alg: key_alg, .. } => {
                if let Some(ka) = key_alg {
                    if !ka.eq_ignore_ascii_case(alg) {
                        return false;
                    }
                }
                match &jwk.algorithm {
                    AlgorithmParameters::RSA(_) => alg.starts_with("RS") || alg.starts_with("PS"),
                    AlgorithmParameters::EllipticCurve(ec) => match alg {
                        "ES256" => matches!(ec.curve, EllipticCurve::P256),
                        "ES384" => matches!(ec.curve, EllipticCurve::P384),
                        _ => false,
                    },
                    _ => false,
                }
            }
            Self::MlDsa65 { .. } => alg == "ML-DSA-65",
            Self::MlDsa87 { .. } => alg == "ML-DSA-87",
        }
    }
}

pub struct OidcProvider {
    issuer: String,
    client_id: String,
    client_secret: String,
    scopes: String,
    allowed_algs: Vec<String>,
    require_pq: bool,
    http: reqwest::Client,
    clock_leeway: u64,
    discovery: Mutex<Cache<Discovery>>,
    jwks: Mutex<Cache<Vec<VerificationKey>>>,
}

impl OidcProvider {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        issuer: &str,
        client_id: &str,
        client_secret: &str,
        scopes: &str,
        clock_leeway: u64,
        allowed_algs: &[String],
        require_pq: bool,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(format!("OpenSLO/{}", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(5))
            // Token/backchannel requests carry secrets or single-use codes: never follow redirects.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building HTTP client")?;
        Ok(Self {
            issuer: issuer.trim_end_matches('/').to_string(),
            client_id: client_id.trim().to_string(),
            client_secret: client_secret.trim().to_string(),
            scopes: scopes.trim().to_string(),
            allowed_algs: allowed_algs
                .iter()
                .map(|a| a.trim().to_ascii_uppercase())
                .collect(),
            require_pq,
            http,
            clock_leeway,
            discovery: Mutex::new(Cache::default()),
            jwks: Mutex::new(Cache::default()),
        })
    }

    #[allow(dead_code)]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn scopes(&self) -> &str {
        &self.scopes
    }

    pub async fn get_discovery(&self) -> Result<Discovery> {
        {
            let guard = self.discovery.lock().await;
            if let (Some(value), Some(age)) = (guard.value.as_ref(), guard.age()) {
                if age < DISCOVERY_TTL {
                    return Ok(value.clone());
                }
            }
        }
        let url = format!("{}/.well-known/openid-configuration", self.issuer);
        let mut last_err = None;
        let mut fetched = None;
        for attempt in 0..2 {
            match self.fetch_json(&url).await {
                Ok(value) => {
                    let disco: Discovery =
                        serde_json::from_value(value).context("decoding OIDC discovery")?;
                    if !disco.issuer.is_empty()
                        && disco.issuer.trim_end_matches('/') != self.issuer
                    {
                        bail!("OIDC discovery issuer mismatch: {:?}", disco.issuer);
                    }
                    for (name, endpoint) in [
                        ("authorization_endpoint", &disco.authorization_endpoint),
                        ("token_endpoint", &disco.token_endpoint),
                        ("jwks_uri", &disco.jwks_uri),
                    ] {
                        let parsed = Url::parse(endpoint)
                            .with_context(|| format!("OIDC discovery has invalid {name}"))?;
                        if !matches!(parsed.scheme(), "http" | "https")
                            || parsed.host_str().is_none()
                        {
                            bail!("OIDC discovery {name} must be an absolute http(s) URL");
                        }
                    }
                    if let Some(endpoint) = &disco.userinfo_endpoint {
                        let parsed = Url::parse(endpoint)
                            .context("OIDC discovery has invalid userinfo_endpoint")?;
                        if !matches!(parsed.scheme(), "http" | "https")
                            || parsed.host_str().is_none()
                        {
                            bail!("OIDC discovery userinfo_endpoint must be an absolute http(s) URL");
                        }
                    }
                    if let Some(endpoint) = &disco.end_session_endpoint {
                        let parsed = Url::parse(endpoint)
                            .context("OIDC discovery has invalid end_session_endpoint")?;
                        if !matches!(parsed.scheme(), "http" | "https")
                            || parsed.host_str().is_none()
                        {
                            bail!("OIDC discovery end_session_endpoint must be an absolute http(s) URL");
                        }
                    }
                    fetched = Some(disco);
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
        let disco = fetched.ok_or_else(|| last_err.unwrap_or_else(|| anyhow!("discovery failed")))?;
        let mut guard = self.discovery.lock().await;
        guard.value = Some(disco.clone());
        guard.fetched_at = Some(Instant::now());
        Ok(disco)
    }

    async fn fetch_json(&self, url: &str) -> Result<Value> {
        let resp = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "GET {url} returned HTTP {}: {}",
                status.as_u16(),
                truncate(&body, 200)
            );
        }
        serde_json::from_str(&body).with_context(|| format!("decoding JSON from {url}"))
    }

    async fn fetch_jwks(&self, force: bool) -> Result<Vec<VerificationKey>> {
        {
            let guard = self.jwks.lock().await;
            if let (Some(keys), Some(age)) = (guard.value.as_ref(), guard.age()) {
                if (!force && age < JWKS_TTL)
                    || (force && age < MIN_REFRESH_INTERVAL)
                {
                    return Ok(keys.clone());
                }
            }
        }

        let disco = self.get_discovery().await?;
        let raw = self.fetch_json(&disco.jwks_uri).await?;
        let keys = parse_jwks(&raw, &self.allowed_algs, self.require_pq)?;
        let mut guard = self.jwks.lock().await;
        guard.value = Some(keys.clone());
        guard.fetched_at = Some(Instant::now());
        Ok(keys)
    }

    pub async fn verify_jwt(&self, token: &str, opts: &VerifyOptions<'_>) -> Result<VerifiedToken> {
        let parts = parse_compact(token)?;
        let header = parse_header(parts.header_b64)?;
        check_header_policy(&header, &self.allowed_algs, self.require_pq, opts)?;

        let keys = self.fetch_jwks(false).await?;
        let mut last_err = None;
        for (attempt, force) in [(0usize, false), (1usize, true)] {
            let keys = if attempt == 0 {
                keys.clone()
            } else {
                self.fetch_jwks(force).await?
            };
            let candidates: Vec<&VerificationKey> = keys
                .iter()
                .filter(|k| {
                    header
                        .kid
                        .as_deref()
                        .map(|kid| k.kid() == Some(kid))
                        .unwrap_or(true)
                        && k.matches_alg(&header.alg)
                })
                .collect();
            if candidates.is_empty() {
                last_err = Some(anyhow!(
                    "no matching signing key for kid {:?} and alg {:?}",
                    header.kid,
                    header.alg
                ));
                continue;
            }
            for key in candidates {
                match verify_with_key(token, &parts, &header, key, opts, &self.issuer, self.clock_leeway)
                {
                    Ok(claims) => {
                        return Ok(VerifiedToken {
                            header,
                            claims,
                        })
                    }
                    Err(JwtVerifyError::Claims(err)) => {
                        // Signature was valid; do not refresh JWKS for expired/wrong-aud tokens.
                        return Err(err);
                    }
                    Err(JwtVerifyError::Signature(err)) => {
                        last_err = Some(err);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("JWT verification failed")))
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> Result<TokenResponse> {
        let disco = self.get_discovery().await?;
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
            ("client_id", self.client_id.as_str()),
        ];
        if !self.client_secret.is_empty() {
            form.push(("client_secret", self.client_secret.as_str()));
        }
        let resp = self
            .http
            .post(&disco.token_endpoint)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&form)
            .send()
            .await
            .context("POST token endpoint")?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "token endpoint returned HTTP {}: {}",
                status.as_u16(),
                truncate(&body, 300)
            );
        }
        serde_json::from_str(&body).context("decoding token endpoint response")
    }

    pub async fn fetch_userinfo(&self, access_token: &str) -> Result<Value> {
        let disco = self.get_discovery().await?;
        let endpoint = disco
            .userinfo_endpoint
            .ok_or_else(|| anyhow!("issuer does not advertise a userinfo endpoint"))?;
        let resp = self
            .http
            .get(&endpoint)
            .header(reqwest::header::ACCEPT, "application/json")
            .bearer_auth(access_token)
            .send()
            .await
            .context("GET userinfo endpoint")?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "userinfo endpoint returned HTTP {}: {}",
                status.as_u16(),
                truncate(&body, 200)
            );
        }
        serde_json::from_str(&body).context("decoding userinfo response")
    }

    pub async fn end_session_url(
        &self,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
        client_id: Option<&str>,
        state: Option<&str>,
    ) -> Result<String> {
        let disco = self.get_discovery().await?;
        let base = disco
            .end_session_endpoint
            .ok_or_else(|| anyhow!("issuer does not advertise end_session_endpoint"))?;
        let mut url = Url::parse(&base).context("invalid end_session_endpoint")?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(hint) = id_token_hint {
                if !hint.is_empty() {
                    pairs.append_pair("id_token_hint", hint);
                }
            }
            if let Some(cid) = client_id {
                if !cid.is_empty() {
                    pairs.append_pair("client_id", cid);
                }
            }
            if let Some(target) = post_logout_redirect_uri {
                if !target.is_empty() {
                    pairs.append_pair("post_logout_redirect_uri", target);
                }
            }
            if let Some(state) = state {
                if !state.is_empty() {
                    pairs.append_pair("state", state);
                }
            }
        }
        Ok(url.to_string())
    }
}

struct JwtParts<'a> {
    header_b64: &'a str,
    payload_b64: &'a str,
    signature_b64: &'a str,
    signing_input: String,
}

fn parse_compact(token: &str) -> Result<JwtParts<'_>> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        bail!("malformed JWT");
    }
    Ok(JwtParts {
        header_b64: parts[0],
        payload_b64: parts[1],
        signature_b64: parts[2],
        signing_input: format!("{}.{}", parts[0], parts[1]),
    })
}

fn decode_b64url(input: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(input.as_bytes())
        .or_else(|_| {
            // Tolerate padded base64url values from some JWKS publishers.
            base64::engine::general_purpose::URL_SAFE.decode(input.as_bytes())
        })
        .with_context(|| "invalid base64url data")
}

fn parse_header(header_b64: &str) -> Result<JwtHeader> {
    let raw = decode_b64url(header_b64).context("decoding JWT header")?;
    let value: Value = serde_json::from_slice(&raw).context("decoding JWT header JSON")?;
    let obj = value.as_object().ok_or_else(|| anyhow!("JWT header is not an object"))?;
    for forbidden in ["jwk", "jku", "x5u", "x5c"] {
        if obj.contains_key(forbidden) {
            bail!("JWT header contains forbidden embedded key parameter {forbidden:?}");
        }
    }
    if obj.contains_key("crit") {
        bail!("JWT header contains unsupported crit parameter");
    }
    let alg = obj
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("JWT header missing alg"))?
        .trim()
        .to_string();
    if alg.is_empty() {
        bail!("JWT header has empty alg");
    }
    let kid = obj.get("kid").and_then(Value::as_str).map(|s| s.to_string());
    let typ = obj.get("typ").and_then(Value::as_str).map(|s| s.to_string());
    Ok(JwtHeader { alg, kid, typ })
}

fn check_header_policy(
    header: &JwtHeader,
    allowed_algs: &[String],
    require_pq: bool,
    opts: &VerifyOptions<'_>,
) -> Result<()> {
    let alg = header.alg.as_str();
    if !is_supported_alg_name(alg) {
        bail!("unsupported JWT signing algorithm {alg:?}");
    }
    if !allowed_algs.iter().any(|a| a.eq_ignore_ascii_case(alg)) {
        bail!("JWT signing algorithm {alg:?} is not allowed by configuration");
    }
    if require_pq && !is_pq_alg_name(alg) {
        bail!("post-quantum JWT signing algorithm required, got {alg:?}");
    }
    if let Some(expected_typ) = opts.required_typ {
        let typ = header.typ.as_deref().unwrap_or("");
        if !typ.eq_ignore_ascii_case(expected_typ) {
            bail!("unexpected JWT typ header {typ:?}");
        }
    }
    Ok(())
}

pub fn is_supported_alg_name(name: &str) -> bool {
    matches!(
        name,
        "RS256"
            | "RS384"
            | "RS512"
            | "PS256"
            | "PS384"
            | "PS512"
            | "ES256"
            | "ES384"
            | "ML-DSA-65"
            | "ML-DSA-87"
    )
}

pub fn is_pq_alg_name(name: &str) -> bool {
    matches!(name, "ML-DSA-65" | "ML-DSA-87")
}

fn classical_algorithm(name: &str) -> Option<Algorithm> {
    match name {
        "RS256" => Some(Algorithm::RS256),
        "RS384" => Some(Algorithm::RS384),
        "RS512" => Some(Algorithm::RS512),
        "PS256" => Some(Algorithm::PS256),
        "PS384" => Some(Algorithm::PS384),
        "PS512" => Some(Algorithm::PS512),
        "ES256" => Some(Algorithm::ES256),
        "ES384" => Some(Algorithm::ES384),
        _ => None,
    }
}

enum JwtVerifyError {
    Signature(anyhow::Error),
    Claims(anyhow::Error),
}

fn verify_with_key(
    token: &str,
    parts: &JwtParts<'_>,
    header: &JwtHeader,
    key: &VerificationKey,
    opts: &VerifyOptions<'_>,
    issuer: &str,
    clock_leeway: u64,
) -> std::result::Result<Value, JwtVerifyError> {
    match key {
        VerificationKey::Classical { jwk, .. } => {
            let alg = classical_algorithm(&header.alg)
                .ok_or_else(|| anyhow!("no classical verifier for alg {:?}", header.alg))
                .map_err(JwtVerifyError::Signature)?;
            let decoding_key = DecodingKey::from_jwk(jwk)
                .context("building decoding key from JWK")
                .map_err(JwtVerifyError::Signature)?;
            let ok = verify_signature(
                parts.signature_b64,
                parts.signing_input.as_bytes(),
                &decoding_key,
                alg,
            )
            .context("verifying JWT signature")
            .map_err(JwtVerifyError::Signature)?;
            if !ok {
                return Err(JwtVerifyError::Signature(anyhow!(
                    "JWT signature verification failed"
                )));
            }
        }
        VerificationKey::MlDsa65 { key, .. } => {
            if header.alg != "ML-DSA-65" {
                return Err(JwtVerifyError::Signature(anyhow!("key/algorithm mismatch")));
            }
            verify_mldsa::<MlDsa65>(token, parts, header, key)
                .map_err(JwtVerifyError::Signature)?;
        }
        VerificationKey::MlDsa87 { key, .. } => {
            if header.alg != "ML-DSA-87" {
                return Err(JwtVerifyError::Signature(anyhow!("key/algorithm mismatch")));
            }
            verify_mldsa::<MlDsa87>(token, parts, header, key)
                .map_err(JwtVerifyError::Signature)?;
        }
    }
    let payload = decode_b64url(parts.payload_b64)
        .context("decoding JWT payload")
        .map_err(JwtVerifyError::Claims)?;
    let claims: Value = serde_json::from_slice(&payload)
        .context("decoding JWT payload JSON")
        .map_err(JwtVerifyError::Claims)?;
    let leeway = opts.leeway.unwrap_or(clock_leeway);
    let now = unix_now();
    validate_claims(&claims, opts, issuer, now, leeway).map_err(JwtVerifyError::Claims)?;
    Ok(claims)
}

fn verify_mldsa<P>(
    _token: &str,
    parts: &JwtParts<'_>,
    header: &JwtHeader,
    key: &MlDsaVerifyingKey<P>,
) -> Result<()>
where
    P: ml_dsa::MlDsaParams,
    MlDsaVerifyingKey<P>: MlDsaVerifier<MlDsaSignature<P>>,
    MlDsaSignature<P>: for<'a> TryFrom<&'a [u8]>,
{
    if header.alg == "ML-DSA-65" || header.alg == "ML-DSA-87" {
        let sig_bytes = decode_b64url(parts.signature_b64).context("decoding ML-DSA signature")?;
        let signature = MlDsaSignature::<P>::try_from(sig_bytes.as_slice())
            .map_err(|_| anyhow!("invalid ML-DSA signature encoding"))?;
        key.verify(parts.signing_input.as_bytes(), &signature)
            .map_err(|_| anyhow!("ML-DSA signature verification failed"))?;
        Ok(())
    } else {
        bail!("key/algorithm mismatch");
    }
}

fn validate_claims(
    claims: &Value,
    opts: &VerifyOptions<'_>,
    issuer: &str,
    now: i64,
    leeway: u64,
) -> Result<()> {
    let obj = claims.as_object().ok_or_else(|| anyhow!("JWT payload is not an object"))?;
    let leeway = leeway.min(i64::MAX as u64) as i64;

    let iss = obj
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("JWT missing iss claim"))?;
    if iss.trim_end_matches('/') != issuer.trim_end_matches('/') {
        bail!("JWT issuer mismatch");
    }

    let sub = obj
        .get("sub")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("JWT missing sub claim"))?;
    if sub.is_empty() {
        bail!("JWT has empty sub claim");
    }

    if opts.validate_exp {
        let exp = obj
            .get("exp")
            .and_then(claim_timestamp)
            .ok_or_else(|| anyhow!("JWT missing exp claim"))?;
        if exp.saturating_add(leeway) < now {
            bail!("JWT has expired");
        }
    } else if let Some(exp) = obj.get("exp").and_then(claim_timestamp) {
        if exp.saturating_add(leeway) < now {
            bail!("JWT has expired");
        }
    }

    if let Some(nbf) = obj.get("nbf") {
        let nbf = claim_timestamp(nbf).ok_or_else(|| anyhow!("JWT nbf claim is not numeric"))?;
        if nbf > now.saturating_add(leeway) {
            bail!("JWT is not yet valid");
        }
    }
    if opts.require_iat {
        let iat = obj
            .get("iat")
            .and_then(claim_timestamp)
            .ok_or_else(|| anyhow!("JWT missing iat claim"))?;
        if iat > now.saturating_add(leeway) {
            bail!("JWT iat is in the future");
        }
    } else if let Some(iat) = obj.get("iat").and_then(claim_timestamp) {
        if iat > now.saturating_add(leeway) {
            bail!("JWT iat is in the future");
        }
    }

    if let Some(expected) = opts.expected_audiences {
        if expected.is_empty() {
            bail!("no expected token audience configured");
        }
        let audiences = claim_string_list(claims, "aud");
        if audiences.is_empty() {
            bail!("JWT missing aud claim");
        }
        if !audiences
            .iter()
            .any(|a| expected.iter().any(|e| e == a))
        {
            bail!("JWT audience mismatch");
        }
    }
    Ok(())
}

fn claim_timestamp(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
        .or_else(|| value.as_f64().map(|v| v.floor() as i64))
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_jwks(raw: &Value, allowed_algs: &[String], require_pq: bool) -> Result<Vec<VerificationKey>> {
    let keys = raw
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("JWKS missing keys array"))?;
    let mut out = Vec::new();
    for key in keys {
        let Some(obj) = key.as_object() else {
            continue;
        };
        if let Some(use_val) = obj.get("use").and_then(Value::as_str) {
            if !use_val.is_empty() && use_val != "sig" {
                continue;
            }
        }
        let kty = obj.get("kty").and_then(Value::as_str).unwrap_or("");
        let kid = obj
            .get("kid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let alg = obj.get("alg").and_then(Value::as_str).map(|s| s.to_string());

        match kty {
            "AKP" => {
                let Some(alg_val) = alg.as_deref() else {
                    continue;
                };
                if require_pq && !is_pq_alg_name(alg_val) {
                    continue;
                }
                if !allowed_algs.iter().any(|a| a.eq_ignore_ascii_case(alg_val)) {
                    continue;
                }
                let Some(pub_val) = obj.get("pub").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(pub_bytes) = decode_b64url(pub_val) else {
                    continue;
                };
                let key = match alg_val {
                    "ML-DSA-65" => match EncodedVerifyingKey::<MlDsa65>::try_from(pub_bytes.as_slice()) {
                        Ok(encoded) => Some(VerificationKey::MlDsa65 {
                            kid,
                            key: MlDsaVerifyingKey::<MlDsa65>::decode(&encoded),
                        }),
                        Err(_) => None,
                    },
                    "ML-DSA-87" => match EncodedVerifyingKey::<MlDsa87>::try_from(pub_bytes.as_slice()) {
                        Ok(encoded) => Some(VerificationKey::MlDsa87 {
                            kid,
                            key: MlDsaVerifyingKey::<MlDsa87>::decode(&encoded),
                        }),
                        Err(_) => None,
                    },
                    _ => None,
                };
                if let Some(k) = key {
                    out.push(k);
                }
            }
            "RSA" | "EC" => {
                if require_pq {
                    continue;
                }
                if let Some(a) = alg.as_deref() {
                    if !allowed_algs.iter().any(|x| x.eq_ignore_ascii_case(a)) {
                        continue;
                    }
                } else {
                    let any_classical = allowed_algs
                        .iter()
                        .any(|a| !is_pq_alg_name(a) && classical_algorithm(a).is_some());
                    if !any_classical {
                        continue;
                    }
                }
                // Rebuild a minimal JWK so unknown fields from other key types never break parsing.
                let mut cleaned = serde_json::Map::new();
                for field in ["kty", "kid", "n", "e", "crv", "x", "y", "use", "alg"] {
                    if let Some(v) = obj.get(field) {
                        cleaned.insert(field.to_string(), v.clone());
                    }
                }
                if let Ok(jwk) = serde_json::from_value::<Jwk>(Value::Object(cleaned)) {
                    if matches!(
                        jwk.algorithm,
                        AlgorithmParameters::RSA(_) | AlgorithmParameters::EllipticCurve(_)
                    ) {
                        out.push(VerificationKey::Classical { jwk, kid, alg });
                    }
                }
            }
            _ => continue,
        }
    }
    if out.is_empty() {
        bail!("JWKS contains no supported verification keys");
    }
    Ok(out)
}

pub fn claim_str(claims: &Value, key: &str) -> Option<String> {
    claims
        .get(key)
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn claim_i64(claims: &Value, key: &str) -> Option<i64> {
    claims.get(key).and_then(claim_timestamp)
}

pub fn claim_string_list(claims: &Value, key: &str) -> Vec<String> {
    match claims.get(key) {
        Some(Value::String(s)) => s
            .split(',')
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

pub fn validate_logout_token(header: &JwtHeader, claims: &Value) -> Result<()> {
    let typ_ok = header
        .typ
        .as_deref()
        .map(|t| t.eq_ignore_ascii_case("logout+jwt"))
        .unwrap_or(false);
    if !typ_ok {
        bail!("logout token typ header must be logout+jwt");
    }
    if claims.get("nonce").is_some() {
        bail!("logout token must not contain nonce");
    }
    if claim_str(claims, "jti").is_none() {
        bail!("logout token missing jti");
    }
    if claim_i64(claims, "iat").is_none() {
        bail!("logout token missing iat");
    }
    if claim_str(claims, "sub").is_none() {
        bail!("logout token missing sub");
    }
    let events = claims
        .get("events")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("logout token missing events object"))?;
    let event = events
        .get(LOGOUT_EVENT)
        .ok_or_else(|| anyhow!("logout token missing backchannel-logout event"))?;
    if !event.is_object() {
        bail!("logout token event value must be an object");
    }
    Ok(())
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        let mut end = max;
        while !s.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}...", &s[..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Generate, Keypair, MlDsa65, MlDsa87, Signer, SigningKey};
    use serde_json::json;

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    fn make_token(signing_key: &SigningKey<MlDsa65>, alg: &str, header_extra: Value, claims: Value) -> String {
        let mut header = header_extra.as_object().cloned().unwrap_or_default();
        header.insert("alg".into(), json!(alg));
        let h = b64(serde_json::to_vec(&header).unwrap().as_slice());
        let p = b64(serde_json::to_vec(&claims).unwrap().as_slice());
        let input = format!("{h}.{p}");
        let sig = signing_key.sign(input.as_bytes());
        format!("{input}.{}", b64(sig.encode().as_slice()))
    }

    fn pq_provider(keys: Vec<VerificationKey>) -> (String, Vec<VerificationKey>) {
        ("https://idp.example".to_string(), keys)
    }

    #[test]
    fn parses_and_verifies_mldsa65_jwks_tokens() {
        let sk = SigningKey::<MlDsa65>::generate();
        let pub_bytes = sk.verifying_key().encode();
        let jwks = json!({
            "keys": [{
                "kty": "AKP",
                "alg": "ML-DSA-65",
                "kid": "pq65",
                "pub": b64(pub_bytes.as_slice()),
                "use": "sig"
            }]
        });
        let keys = parse_jwks(&jwks, &["ML-DSA-65".to_string()], false).unwrap();
        let now = unix_now();
        let token = make_token(
            &sk,
            "ML-DSA-65",
            json!({"kid": "pq65", "typ": "JWT"}),
            json!({"iss": "https://idp.example", "sub": "user-1", "aud": "client-1", "exp": now + 300, "iat": now}),
        );
        let (issuer, keys) = pq_provider(keys);
        let parts = parse_compact(&token).unwrap();
        let header = parse_header(parts.header_b64).unwrap();
        let aud = ["client-1".to_string()];
        let opts = VerifyOptions::audiences(&aud);
        let claims = verify_with_key(&token, &parts, &header, &keys[0], &opts, &issuer, 60)
            .ok()
            .unwrap();
        assert_eq!(claims["sub"], "user-1");
    }

    #[test]
    fn rejects_tampered_mldsa_token_and_wrong_audience() {
        let sk = SigningKey::<MlDsa87>::generate();
        let pub_bytes = sk.verifying_key().encode();
        let jwks = json!({"keys": [{"kty": "AKP", "alg": "ML-DSA-87", "kid": "pq87", "pub": b64(pub_bytes.as_slice())}]});
        let keys = parse_jwks(&jwks, &["ML-DSA-87".to_string()], true).unwrap();
        let now = unix_now();
        let header = json!({"kid": "pq87", "typ": "JWT"});
        let claims = json!({"iss": "https://idp.example", "sub": "u", "aud": "c", "exp": now + 300, "iat": now});
        let token = {
            let mut h = header.as_object().unwrap().clone();
            h.insert("alg".into(), json!("ML-DSA-87"));
            let hb = b64(serde_json::to_vec(&Value::Object(h)).unwrap().as_slice());
            let pb = b64(serde_json::to_vec(&claims).unwrap().as_slice());
            let input = format!("{hb}.{pb}");
            let sig = sk.sign(input.as_bytes());
            format!("{input}.{}", b64(sig.encode().as_slice()))
        };
        let bad = format!("{}x", token);
        let parts = parse_compact(&bad).unwrap();
        let parsed_header = parse_header(parts.header_b64).unwrap();
        let aud = ["c".to_string()];
        let opts = VerifyOptions::audiences(&aud);
        assert!(verify_with_key(&bad, &parts, &parsed_header, &keys[0], &opts, "https://idp.example", 60).is_err());

        let parts = parse_compact(&token).unwrap();
        let parsed_header = parse_header(parts.header_b64).unwrap();
        let wrong_aud = ["other".to_string()];
        let wrong = VerifyOptions::audiences(&wrong_aud);
        assert!(verify_with_key(&token, &parts, &parsed_header, &keys[0], &wrong, "https://idp.example", 60).is_err());
    }

    #[test]
    fn filters_unsupported_jwks_keys() {
        let sk = SigningKey::<MlDsa65>::generate();
        let pub_bytes = sk.verifying_key().encode();
        let jwks = json!({
            "keys": [
                {"kty": "AKP", "alg": "ML-KEM-768", "kid": "kem", "pub": "AAAA"},
                {"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq65", "pub": b64(pub_bytes.as_slice())},
                {"kty": "RSA", "alg": "RS256", "kid": "rsa1", "n": "AQAB", "e": "AQAB"}
            ]
        });
        let keys = parse_jwks(&jwks, &["ML-DSA-65".to_string(), "RS256".to_string()], false).unwrap();
        assert_eq!(keys.len(), 2);
        let pq_only = parse_jwks(&jwks, &["ML-DSA-65".to_string(), "RS256".to_string()], true).unwrap();
        assert_eq!(pq_only.len(), 1);
    }

    #[test]
    fn validate_logout_token_rules() {
        let now = unix_now();
        let sk = SigningKey::<MlDsa65>::generate();
        let jwks = json!({"keys": [{"kty": "AKP", "alg": "ML-DSA-65", "kid": "k", "pub": b64(sk.verifying_key().encode().as_slice())}]});
        let keys = parse_jwks(&jwks, &["ML-DSA-65".into()], false).unwrap();
        let good_claims = json!({
            "iss": "https://idp.example", "sub": "u", "aud": "c",
            "exp": now + 120, "iat": now, "jti": "j1",
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}}
        });
        let token = make_token(&sk, "ML-DSA-65", json!({"kid": "k", "typ": "logout+jwt"}), good_claims.clone());
        let parts = parse_compact(&token).unwrap();
        let header = parse_header(parts.header_b64).unwrap();
        let aud = ["c".to_string()];
        let opts = VerifyOptions::audiences(&aud)
            .with_required_typ("logout+jwt")
            .with_require_iat(true);
        let claims = verify_with_key(&token, &parts, &header, &keys[0], &opts, "https://idp.example", 60)
            .ok()
            .unwrap();
        validate_logout_token(&header, &claims).unwrap();

        let mut with_nonce = good_claims.clone();
        with_nonce["nonce"] = json!("n");
        assert!(validate_logout_token(&header, &with_nonce).is_err());
        let mut wrong_typ_header = header.clone();
        wrong_typ_header.typ = Some("JWT".into());
        assert!(validate_logout_token(&wrong_typ_header, &good_claims).is_err());
        let mut no_event = good_claims;
        no_event["events"] = json!({});
        assert!(validate_logout_token(&header, &no_event).is_err());
    }
}
