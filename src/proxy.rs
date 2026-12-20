use crate::config::AppConfig;
use crate::cookies::append_set_cookie;
use axum::body::Body;
use axum::http::header::{
    CONNECTION, CONTENT_LENGTH, HOST, UPGRADE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri};
use hyper::upgrade::OnUpgrade;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::net::SocketAddr;
use std::time::Duration;
use tracing::{debug, warn};
use url::Url;

const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(60);

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

const SPOOFABLE_IDENTITY_HEADERS: &[&str] = &[
    "x-auth-request-user",
    "x-auth-request-email",
    "x-auth-request-sub",
    "x-auth-request-groups",
    "x-auth-request-name",
    "remote-user",
    "remote-email",
    "remote-groups",
    "remote-name",
    "x-forwarded-user",
    "x-forwarded-email",
    "x-forwarded-groups",
    "x-forwarded-name",
    "x-forwarded-sub",
];

#[derive(Clone)]
pub struct ProxyClient {
    client: Client<HttpsConnector<HttpConnector>, Body>,
}

impl ProxyClient {
    pub fn new() -> Self {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(10)));
        http.set_nodelay(true);

        #[allow(deprecated)]
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);

        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .http1_title_case_headers(false)
            .build(https);

        Self { client }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn forward(
        &self,
        mut req: Request<Body>,
        app: &AppConfig,
        original_host: &str,
        forwarded_proto: &str,
        peer_addr: Option<SocketAddr>,
        injected_headers: &[(String, String)],
        strip_identity: bool,
        extra_set_cookies: Vec<HeaderValue>,
    ) -> Response<Body> {
        let Some(upstream_base) = app.upstream_url.as_ref() else {
            return error_response(StatusCode::BAD_GATEWAY, "Upstream not configured");
        };

        let is_ws = app.websocket && is_websocket_upgrade(req.headers());
        let client_on_upgrade = if is_ws {
            req.extensions_mut().remove::<OnUpgrade>()
        } else {
            None
        };

        let target_uri = match build_upstream_uri(upstream_base, req.uri()) {
            Ok(uri) => uri,
            Err(_) => {
                return error_response(StatusCode::BAD_REQUEST, "Invalid request URI");
            }
        };

        let preserve_host = app.preserve_host.unwrap_or(true);
        let upstream_authority = upstream_base
            .host_str()
            .map(|host| match upstream_base.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            })
            .unwrap_or_default();

        let (parts, body) = req.into_parts();
        let mut out_headers = parts.headers;
        let conn_nominated = connection_header_tokens(&out_headers);

        if is_ws {
            remove_hop_by_hop(&mut out_headers, &conn_nominated, true);
        } else {
            remove_hop_by_hop(&mut out_headers, &conn_nominated, false);
        }

        if strip_identity {
            strip_identity_headers(&mut out_headers, app);
        }

        // Rewrite Host header according to app config.
        if preserve_host && !original_host.is_empty() {
            if let Ok(v) = HeaderValue::from_str(original_host) {
                out_headers.insert(HOST, v);
            }
        } else if !upstream_authority.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&upstream_authority) {
                out_headers.insert(HOST, v);
            }
        }

        // Set forwarding metadata headers cleanly.
        if !original_host.is_empty() {
            if let Ok(v) = HeaderValue::from_str(original_host) {
                out_headers.insert(HeaderName::from_static("x-forwarded-host"), v);
            }
        }
        if matches!(forwarded_proto, "http" | "https") {
            out_headers.insert(
                HeaderName::from_static("x-forwarded-proto"),
                HeaderValue::from_static(if forwarded_proto == "https" {
                    "https"
                } else {
                    "http"
                }),
            );
        }
        if let Some(addr) = peer_addr {
            append_forwarded_for(&mut out_headers, addr);
        }

        // Inject trusted identity headers (Forward mode).
        for (name, value) in injected_headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                out_headers.insert(hn, hv);
            }
        }

        // For WebSocket upgrades, ensure Upgrade and Connection headers are present.
        if is_ws {
            out_headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
            out_headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        }

        // Let hyper compute framing if Content-Length was invalid; keep valid Content-Length.
        if out_headers.get(CONTENT_LENGTH).is_some_and(|v| v.to_str().is_err()) {
            out_headers.remove(CONTENT_LENGTH);
        }

        let mut upstream_req = Request::builder()
            .method(parts.method)
            .uri(target_uri)
            .body(body)
            .unwrap_or_else(|_| Request::new(Body::empty()));
        *upstream_req.headers_mut() = out_headers;

        let resp = match tokio::time::timeout(
            UPSTREAM_HEADER_TIMEOUT,
            self.client.request(upstream_req),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(err)) => {
                warn!(app = %app.name, error = %err, "upstream request failed");
                return error_response(StatusCode::BAD_GATEWAY, "Upstream unavailable");
            }
            Err(_) => {
                warn!(app = %app.name, "upstream response headers timed out");
                return error_response(StatusCode::GATEWAY_TIMEOUT, "Upstream timed out");
            }
        };

        let status = resp.status();
        let is_switching = status == StatusCode::SWITCHING_PROTOCOLS;

        let mut resp_headers = resp.headers().clone();
        let resp_conn_nominated = connection_header_tokens(&resp_headers);
        remove_hop_by_hop(&mut resp_headers, &resp_conn_nominated, is_switching);

        for cookie in extra_set_cookies {
            append_set_cookie(&mut resp_headers, cookie);
        }

        if is_ws && is_switching {
            let Some(client_upgrade) = client_on_upgrade else {
                warn!(app = %app.name, "missing client upgrade handle for WebSocket");
                return error_response(StatusCode::BAD_GATEWAY, "WebSocket upgrade failed");
            };
            let mut resp = resp;
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            let app_name = app.name.clone();
            tokio::spawn(async move {
                match tokio::try_join!(client_upgrade, upstream_upgrade) {
                    Ok((client_io, upstream_io)) => {
                        let mut client_io = TokioIo::new(client_io);
                        let mut upstream_io = TokioIo::new(upstream_io);
                        if let Err(err) =
                            tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await
                        {
                            debug!(app = %app_name, error = %err, "websocket tunnel closed");
                        }
                    }
                    Err(err) => {
                        debug!(app = %app_name, error = %err, "websocket upgrade handshake failed");
                    }
                }
            });

            resp_headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
            resp_headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
            let mut out = Response::new(Body::empty());
            *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            *out.headers_mut() = resp_headers;
            return out;
        }

        let body = Body::new(resp.into_body());
        let mut out = Response::new(body);
        *out.status_mut() = status;
        *out.headers_mut() = resp_headers;
        out
    }
}

pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let has_upgrade_conn = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
    let is_ws = headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    has_upgrade_conn && is_ws
}

fn build_upstream_uri(base: &Url, incoming: &Uri) -> Result<Uri, http::uri::InvalidUri> {
    let scheme = base.scheme();
    let authority = match base.port() {
        Some(port) => format!("{}:{}", base.host_str().unwrap_or_default(), port),
        None => base.host_str().unwrap_or_default().to_string(),
    };
    let base_path = base.path().trim_end_matches('/');
    let pq = incoming
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let normalized_pq = if pq.starts_with('/') {
        pq.to_string()
    } else {
        format!("/{pq}")
    };
    let combined = format!("{scheme}://{authority}{base_path}{normalized_pq}");
    combined.parse::<Uri>()
}

fn connection_header_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

fn remove_hop_by_hop(headers: &mut HeaderMap, nominated: &[String], preserve_upgrade: bool) {
    for name in HOP_BY_HOP_HEADERS {
        if preserve_upgrade && (*name == "upgrade" || *name == "connection") {
            continue;
        }
        headers.remove(*name);
    }
    for name in nominated {
        if preserve_upgrade && (name == "upgrade" || name == "connection") {
            continue;
        }
        if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(hn);
        }
    }
}

fn strip_identity_headers(headers: &mut HeaderMap, app: &AppConfig) {
    for name in SPOOFABLE_IDENTITY_HEADERS {
        headers.remove(*name);
    }
    for list in [
        &app.headers.user,
        &app.headers.email,
        &app.headers.sub,
        &app.headers.groups,
        &app.headers.name,
    ] {
        for name in list {
            if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                headers.remove(hn);
            }
        }
    }
}

fn append_forwarded_for(headers: &mut HeaderMap, peer: SocketAddr) {
    let ip = peer.ip().to_string();
    let value = match headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(existing) => format!("{existing}, {ip}"),
        None => ip,
    };
    if let Ok(hv) = HeaderValue::from_str(&value) {
        headers.insert(HeaderName::from_static("x-forwarded-for"), hv);
    }
}

pub fn error_response(status: StatusCode, message: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(message.to_string()))
        .unwrap_or_else(|_| Response::new(Body::from("error")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_upstream_uri_with_and_without_prefix() {
        let base = Url::parse("http://seerr:5055").unwrap();
        let incoming: Uri = "/api/v1/auth/me?foo=1".parse().unwrap();
        assert_eq!(
            build_upstream_uri(&base, &incoming).unwrap().to_string(),
            "http://seerr:5055/api/v1/auth/me?foo=1"
        );

        let base_prefixed = Url::parse("http://app:8080/sub/").unwrap();
        assert_eq!(
            build_upstream_uri(&base_prefixed, &incoming)
                .unwrap()
                .to_string(),
            "http://app:8080/sub/api/v1/auth/me?foo=1"
        );
    }

    #[test]
    fn detects_websocket_upgrade_headers() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        h.insert(UPGRADE, HeaderValue::from_static("WebSocket"));
        assert!(is_websocket_upgrade(&h));

        h.remove(UPGRADE);
        assert!(!is_websocket_upgrade(&h));
    }

    #[test]
    fn strips_hop_by_hop_and_nominated_headers() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("x-custom-hop, keep-alive"));
        h.insert("x-custom-hop", HeaderValue::from_static("secret"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("x-keep-me", HeaderValue::from_static("ok"));
        let nominated = connection_header_tokens(&h);
        remove_hop_by_hop(&mut h, &nominated, false);
        assert!(!h.contains_key("x-custom-hop"));
        assert!(!h.contains_key("keep-alive"));
        assert!(!h.contains_key(CONNECTION));
        assert!(h.contains_key("x-keep-me"));
    }
}
