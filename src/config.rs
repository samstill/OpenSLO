use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use url::Url;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub oidc: OidcConfig,
    #[serde(default)]
    pub apps: Vec<AppConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    pub external_url: String,
    pub database: String,
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,
    #[serde(default)]
    pub cookie_domain: Option<String>,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_secs: i64,
    #[serde(default = "default_true")]
    pub secure_cookies: bool,
    #[serde(default = "default_leeway")]
    pub clock_leeway_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_scopes")]
    pub scopes: String,
    /// Extra client IDs accepted on the back-channel logout endpoint.
    #[serde(default)]
    pub backchannel_client_ids: Vec<String>,
    /// JWT signing algorithms accepted from the issuer. Defaults to every algorithm Pocket ID advertises.
    #[serde(default = "default_allowed_algs")]
    pub allowed_algs: Vec<String>,
    /// Reject classical (non-post-quantum) signatures after switching clients to ML-DSA.
    #[serde(default)]
    pub require_pq: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    /// Gateway owns the OIDC session and injects identity headers into the upstream app.
    Forward,
    /// App owns its login; gateway proxies it and blocks requests carrying a revoked token cookie.
    Guard,
    /// App owns its login; gateway only calls its revoke webhook on back-channel logout.
    Broker,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HeaderConfig {
    pub user: Vec<String>,
    pub email: Vec<String>,
    pub sub: Vec<String>,
    pub groups: Vec<String>,
    pub name: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub name: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    pub mode: AppMode,
    #[serde(default)]
    pub upstream: String,
    #[serde(default)]
    pub client_ids: Vec<String>,
    #[serde(default)]
    pub revoke_url: Option<String>,
    #[serde(default)]
    pub revoke_secret: Option<String>,
    #[serde(default)]
    pub jwt_cookies: Vec<String>,
    #[serde(default)]
    pub jwt_audience: Option<String>,
    #[serde(default)]
    pub clear_cookies: Vec<String>,
    #[serde(default)]
    pub bypass_paths: Vec<String>,
    #[serde(default)]
    pub revoked_redirect: Option<String>,
    #[serde(default)]
    pub rewrite_logout: bool,
    /// Path to intercept for logout rewriting on guard apps (default `/auth/logout`).
    #[serde(default = "default_logout_path")]
    pub logout_path: String,
    /// Login path used after logout and as the default revoked redirect (default `/login`).
    #[serde(default = "default_login_path")]
    pub login_path: String,
    /// Public URL of the app; used for post-logout redirects.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Explicit post_logout_redirect_uri registered with the issuer for this app.
    #[serde(default)]
    pub post_logout_redirect_uri: Option<String>,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default)]
    pub headers: HeaderConfig,
    #[serde(default)]
    pub websocket: bool,
    #[serde(default)]
    pub preserve_host: Option<bool>,

    #[serde(skip)]
    pub upstream_url: Option<Url>,
    #[serde(skip)]
    pub effective_jwt_audience: Option<String>,
    #[serde(skip)]
    pub effective_bypass_paths: Vec<String>,
}

impl Default for HeaderConfig {
    fn default() -> Self {
        Self::default_headers()
    }
}

impl HeaderConfig {
    fn default_headers() -> Self {
        Self {
            user: vec!["X-Auth-Request-User".into(), "Remote-User".into()],
            email: vec!["X-Auth-Request-Email".into(), "Remote-Email".into()],
            sub: vec!["X-Auth-Request-Sub".into()],
            groups: vec!["X-Auth-Request-Groups".into(), "Remote-Groups".into()],
            name: vec!["X-Auth-Request-Name".into(), "Remote-Name".into()],
        }
    }
}

const DEFAULT_GUARD_BYPASS: &[&str] = &[
    "/login",
    "/auth/",
    "/_sso/",
    "/api/auth/providers",
    "/assets/",
    "/static/",
    "/favicon",
    "/manifest",
    "/sw.js",
    "/robots.txt",
];

fn default_listen() -> String {
    "0.0.0.0:8080".into()
}
fn default_cookie_name() -> String {
    "sso_session".into()
}
fn default_session_ttl() -> i64 {
    30 * 24 * 60 * 60
}
fn default_true() -> bool {
    true
}
fn default_leeway() -> u64 {
    60
}
fn default_scopes() -> String {
    "openid profile email".into()
}
fn default_allowed_algs() -> Vec<String> {
    ["RS256", "PS256", "ES256", "ES384", "ML-DSA-65", "ML-DSA-87"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_logout_path() -> String {
    "/auth/logout".into()
}
fn default_login_path() -> String {
    "/login".into()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let expanded = expand_env(&raw)?;
        let mut cfg: Config = toml::from_str(&expanded).context("parsing config TOML")?;
        cfg.normalize()?;
        Ok(cfg)
    }

    pub fn normalize(&mut self) -> Result<()> {
        self.server.external_url = self.server.external_url.trim_end_matches('/').to_string();
        let external = Url::parse(&self.server.external_url)
            .with_context(|| format!("invalid server.external_url {:?}", self.server.external_url))?;
        if !matches!(external.scheme(), "http" | "https") || external.host_str().is_none() {
            bail!("server.external_url must be an absolute http(s) URL");
        }
        if external.query().is_some() || external.fragment().is_some() {
            bail!("server.external_url must not contain a query or fragment");
        }
        if let Some(domain) = &self.server.cookie_domain {
            let d = domain.trim_start_matches('.');
            if d.is_empty() || d.contains('/') || d.contains(':') || d.contains(char::is_whitespace) {
                bail!("server.cookie_domain is invalid: {domain:?}");
            }
        }
        if self.server.session_ttl_secs <= 0 {
            bail!("server.session_ttl_secs must be positive");
        }
        if self.server.cookie_name.is_empty() || self.server.cookie_name.contains(';') {
            bail!("server.cookie_name is invalid");
        }

        self.oidc.issuer = self.oidc.issuer.trim_end_matches('/').to_string();
        let issuer = Url::parse(&self.oidc.issuer)
            .with_context(|| format!("invalid oidc.issuer {:?}", self.oidc.issuer))?;
        if !matches!(issuer.scheme(), "http" | "https") || issuer.host_str().is_none() {
            bail!("oidc.issuer must be an absolute http(s) URL");
        }
        self.oidc.client_id = self.oidc.client_id.trim().to_string();
        self.oidc.client_secret = self.oidc.client_secret.trim().to_string();
        self.oidc.scopes = self.oidc.scopes.trim().to_string();
        self.oidc.allowed_algs = self
            .oidc
            .allowed_algs
            .iter()
            .map(|a| a.trim().to_ascii_uppercase())
            .filter(|a| !a.is_empty())
            .collect();
        if self.oidc.allowed_algs.is_empty() {
            bail!("oidc.allowed_algs must not be empty");
        }
        const KNOWN_ALGS: &[&str] = &[
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ML-DSA-65", "ML-DSA-87",
        ];
        for alg in &self.oidc.allowed_algs {
            if !KNOWN_ALGS.contains(&alg.as_str()) {
                bail!("oidc.allowed_algs contains unsupported algorithm {alg:?}");
            }
        }
        if self.oidc.require_pq
            && !self
                .oidc
                .allowed_algs
                .iter()
                .all(|a| a.starts_with("ML-DSA-"))
        {
            bail!("oidc.require_pq requires oidc.allowed_algs to contain only ML-DSA algorithms");
        }

        let gateway_host = external.host_str().unwrap_or_default().to_ascii_lowercase();
        let cookie_domain = self
            .server
            .cookie_domain
            .as_ref()
            .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty());
        if let Some(domain) = &cookie_domain {
            let host_matches = |host: &str| host == domain || host.ends_with(&format!(".{domain}"));
            if !host_matches(&gateway_host) {
                bail!("server.cookie_domain {domain:?} does not cover server.external_url host {gateway_host:?}");
            }
            for app in &self.apps {
                if app.mode == AppMode::Forward {
                    for h in &app.hosts {
                        if !host_matches(h) {
                            bail!("forward app {:?} host {:?} is not covered by server.cookie_domain {:?}", app.name, h, domain);
                        }
                    }
                }
            }
        }
        let gateway_oidc_enabled = self.gateway_oidc_enabled();
        let gateway_client_id = self.oidc.client_id.clone();
        let mut seen_hosts: HashSet<String> = HashSet::new();
        let mut seen_names: HashSet<String> = HashSet::new();
        for app in &mut self.apps {
            if app.name.is_empty() || !seen_names.insert(app.name.clone()) {
                bail!("app names must be non-empty and unique ({:?})", app.name);
            }
            for h in &mut app.hosts {
                *h = h.trim().to_ascii_lowercase();
                if h.is_empty() || h.contains('/') || h.contains(':') {
                    bail!("app {:?} has invalid host {:?}", app.name, h);
                }
                if !seen_hosts.insert(h.clone()) {
                    bail!("host {:?} is configured for more than one app", h);
                }
            }
            if !app.logout_path.starts_with('/')
                || app.logout_path.starts_with("//")
                || !app.login_path.starts_with('/')
                || app.login_path.starts_with("//")
            {
                bail!("app {:?} logout_path/login_path must be relative paths", app.name);
            }
            app.allowed_groups = app
                .allowed_groups
                .iter()
                .map(|g| g.trim().to_ascii_lowercase())
                .filter(|g| !g.is_empty())
                .collect();

            match app.mode {
                AppMode::Forward | AppMode::Guard => {
                    if app.hosts.is_empty() {
                        bail!("app {:?} requires at least one host", app.name);
                    }
                    if app.upstream.trim().is_empty() {
                        bail!("app {:?} requires upstream", app.name);
                    }
                    let mut url = Url::parse(app.upstream.trim())
                        .with_context(|| format!("app {:?} has invalid upstream", app.name))?;
                    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                        bail!("app {:?} upstream must be an absolute http(s) URL", app.name);
                    }
                    if url.query().is_some() || url.fragment().is_some() {
                        bail!("app {:?} upstream must not contain a query or fragment", app.name);
                    }
                    let trimmed_path = url.path().trim_end_matches('/').to_string();
                    url.set_path(&trimmed_path);
                    app.upstream_url = Some(url);
                }
                AppMode::Broker => {
                    if app.hosts.is_empty() {
                        // Broker apps are not proxied; hosts are optional.
                    }
                    if app.revoke_url.is_none() && app.client_ids.is_empty() {
                        bail!("broker app {:?} needs client_ids and/or revoke_url", app.name);
                    }
                }
            }

            if app.client_ids.is_empty() && app.mode == AppMode::Forward && gateway_oidc_enabled {
                app.client_ids.push(gateway_client_id.clone());
            }
            if let Some(aud) = &app.jwt_audience {
                if !aud.is_empty() && !app.client_ids.contains(aud) {
                    app.client_ids.push(aud.clone());
                }
            }
            if app.client_ids.is_empty() && app.mode == AppMode::Guard {
                bail!("guard app {:?} needs client_ids or jwt_audience", app.name);
            }
            app.effective_jwt_audience = app.jwt_audience.clone().or_else(|| app.client_ids.first().cloned());

            if let Some(uri) = &app.post_logout_redirect_uri {
                let parsed = Url::parse(uri)
                    .with_context(|| format!("app {:?} has invalid post_logout_redirect_uri", app.name))?;
                if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                    bail!("app {:?} post_logout_redirect_uri must be absolute http(s)", app.name);
                }
            }

            match app.mode {
                AppMode::Guard => {
                    if app.jwt_cookies.is_empty() {
                        bail!("guard app {:?} requires jwt_cookies", app.name);
                    }
                    if app.effective_jwt_audience.is_none() {
                        bail!("guard app {:?} requires jwt_audience or client_ids", app.name);
                    }
                    if app.effective_bypass_paths.is_empty() {
                        app.effective_bypass_paths = app.bypass_paths.clone();
                        if app.effective_bypass_paths.is_empty() {
                            app.effective_bypass_paths = DEFAULT_GUARD_BYPASS.iter().map(|s| s.to_string()).collect();
                        }
                    }
                    if app.rewrite_logout
                        && app.public_url.is_none()
                        && app.post_logout_redirect_uri.is_none()
                    {
                        bail!(
                            "guard app {:?} with rewrite_logout requires public_url or post_logout_redirect_uri",
                            app.name
                        );
                    }
                    if let Some(public_url) = &app.public_url {
                        let parsed = Url::parse(public_url)
                            .with_context(|| format!("app {:?} has invalid public_url", app.name))?;
                        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                            bail!("app {:?} public_url must be absolute http(s)", app.name);
                        }
                    }
                }
                AppMode::Forward => {
                    if self.server.cookie_domain.is_none() && app.hosts.iter().any(|h| h != &gateway_host) {
                        bail!(
                            "forward app {:?} uses a different host than server.external_url; \
                             set server.cookie_domain so the gateway session cookie is shared",
                            app.name
                        );
                    }
                }
                AppMode::Broker => {}
            }
        }
        Ok(())
    }

    pub fn gateway_oidc_enabled(&self) -> bool {
        let id = self.oidc.client_id.trim();
        !id.is_empty() && !id.starts_with("REPLACE") && !id.starts_with("GATEWAY_CLIENT_ID")
    }

    pub fn external_host(&self) -> String {
        Url::parse(&self.server.external_url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .unwrap_or_default()
    }

    #[allow(dead_code)]
    pub fn external_port(&self) -> Option<u16> {
        Url::parse(&self.server.external_url).ok().and_then(|u| u.port())
    }

    #[allow(dead_code)]
    pub fn external_scheme(&self) -> String {
        Url::parse(&self.server.external_url)
            .ok()
            .map(|u| u.scheme().to_string())
            .unwrap_or_else(|| "https".into())
    }

    pub fn host_map(&self) -> HashMap<String, usize> {
        let mut map = HashMap::new();
        for (i, app) in self.apps.iter().enumerate() {
            for h in &app.hosts {
                map.insert(h.clone(), i);
            }
        }
        map
    }

    /// All client IDs whose logout tokens the gateway should accept.
    pub fn known_audiences(&self) -> HashSet<String> {
        let mut set = HashSet::new();
        if self.gateway_oidc_enabled() {
            set.insert(self.oidc.client_id.clone());
        }
        for id in &self.oidc.backchannel_client_ids {
            if !id.trim().is_empty() {
                set.insert(id.trim().to_string());
            }
        }
        for app in &self.apps {
            for id in &app.client_ids {
                if !id.trim().is_empty() {
                    set.insert(id.trim().to_string());
                }
            }
        }
        set
    }
}

fn expand_env(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    for line in input.split_inclusive('\n') {
        if line.trim_start().starts_with('#') {
            out.push_str(line);
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let Some(end) = after.find('}') else {
                out.push_str(&rest[start..]);
                rest = "";
                break;
            };
            let name = &after[..end];
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                out.push_str(&rest[start..start + 2 + end + 1]);
            } else {
                let value = std::env::var(name).with_context(|| {
                    format!("environment variable {name} referenced by config is not set")
                })?;
                out.push_str(&value);
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_app_uses_gateway_client() {
        let mut c = base();
        c.server.cookie_domain = Some(".example.com".into());
        c.normalize().unwrap();
        assert_eq!(c.apps[0].client_ids, vec!["gw"]);
        assert!(c.known_audiences().contains("gw"));
    }

    #[test]
    fn guard_defaults_bypass() {
        let mut c: Config = toml::from_str(
            r#"
[server]
external_url = "https://sso.example.com"
database = "/tmp/x.db"
[oidc]
issuer = "https://idp.example.com"
client_id = "gw"
[[apps]]
name = "app"
hosts = ["chat.example.com"]
mode = "guard"
upstream = "http://app:3000"
client_ids = ["hermes"]
jwt_cookies = ["hermes_session_at"]
"#,
        )
        .unwrap();
        c.normalize().unwrap();
        assert!(c.apps[0].effective_bypass_paths.iter().any(|p| p == "/login"));
    }

    fn base() -> Config {
        toml::from_str(
            r#"
[server]
external_url = "https://sso.example.com"
database = "/tmp/x.db"
[oidc]
issuer = "https://idp.example.com"
client_id = "gw"
[[apps]]
name = "app"
hosts = ["app.example.com"]
mode = "forward"
upstream = "http://app:3000"
"#,
        )
        .unwrap()
    }
}
