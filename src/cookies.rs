use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};

/// Parse a `Cookie` header into `(name, value)` pairs, ignoring malformed items.
pub fn parse_cookies(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in headers.get_all(COOKIE) {
        let Ok(s) = raw.to_str() else {
            continue;
        };
        for part in s.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((name, value)) = trimmed.split_once('=') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() || !is_valid_cookie_name(name) {
                continue;
            }
            out.push((name.to_string(), value.trim().to_string()));
        }
    }
    out
}

/// Return the first value matching an exact cookie name.
pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    parse_cookies(headers)
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

/// Match a cookie name against a configured pattern.
/// Patterns ending in `*` match by prefix (e.g. `hermes_session_at*`);
/// otherwise matching is exact.
pub fn cookie_matches(name: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        name.starts_with(prefix)
    } else {
        name == pattern
    }
}

/// Return all `(name, value)` pairs whose name matches any of `patterns`.
pub fn matching_cookies(headers: &HeaderMap, patterns: &[String]) -> Vec<(String, String)> {
    if patterns.is_empty() {
        return Vec::new();
    }
    parse_cookies(headers)
        .into_iter()
        .filter(|(name, _)| patterns.iter().any(|p| cookie_matches(name, p)))
        .collect()
}

/// Expand configured clear-cookie patterns against both literal names and any matching cookies
/// actually present in the request (so wildcarded names like `hermes_session_at_*` get cleared).
pub fn expand_clear_cookie_names(headers: &HeaderMap, patterns: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let push_unique = |list: &mut Vec<String>, candidate: &str| {
        if is_valid_cookie_name(candidate) && !list.iter().any(|n| n == candidate) {
            list.push(candidate.to_string());
        }
    };
    for pattern in patterns {
        if !pattern.contains('*') {
            push_unique(&mut names, pattern);
        }
    }
    for (name, _) in parse_cookies(headers) {
        if patterns.iter().any(|p| cookie_matches(&name, p)) {
            push_unique(&mut names, &name);
        }
    }
    names
}

pub fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
                    | b'0'..=b'9' | b'A'..=b'Z' | b'^' | b'_' | b'`' | b'a'..=b'z' | b'|' | b'~'
            )
        })
}

fn is_safe_cookie_attr(s: &str) -> bool {
    !s.bytes().any(|b| b < 0x20 || b == 0x7f || b == b';')
}

pub fn build_set_cookie(
    name: &str,
    value: &str,
    max_age_secs: i64,
    path: &str,
    domain: Option<&str>,
    secure: bool,
    same_site: &str,
) -> Option<HeaderValue> {
    if !is_valid_cookie_name(name)
        || !is_safe_cookie_attr(value)
        || !is_safe_cookie_attr(path)
        || !is_safe_cookie_attr(same_site)
    {
        return None;
    }
    let mut header = format!(
        "{name}={value}; Path={path}; HttpOnly; SameSite={same_site}; Max-Age={max_age_secs}"
    );
    if let Some(d) = domain.map(str::trim).filter(|d| !d.is_empty()) {
        if !is_safe_cookie_attr(d) {
            return None;
        }
        header.push_str("; Domain=");
        header.push_str(d);
    }
    if secure {
        header.push_str("; Secure");
    }
    HeaderValue::from_str(&header).ok()
}

pub fn build_clear_cookie(
    name: &str,
    path: &str,
    domain: Option<&str>,
    secure: bool,
) -> Option<HeaderValue> {
    build_set_cookie(name, "", 0, path, domain, secure, "Lax")
}

pub fn append_set_cookie(headers: &mut HeaderMap, cookie: HeaderValue) {
    headers.append(SET_COOKIE, cookie);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiple_cookies_and_preserves_equals() {
        let mut h = HeaderMap::new();
        h.insert(
            COOKIE,
            HeaderValue::from_static("a=1; hermes_session_at_abc=tok==; badpair; sso_session=xyz"),
        );
        assert_eq!(get_cookie(&h, "a").as_deref(), Some("1"));
        assert_eq!(
            get_cookie(&h, "hermes_session_at_abc").as_deref(),
            Some("tok==")
        );
        assert_eq!(get_cookie(&h, "sso_session").as_deref(), Some("xyz"));
        assert_eq!(get_cookie(&h, "missing"), None);
    }

    #[test]
    fn wildcard_matching_and_clear_expansion() {
        let mut h = HeaderMap::new();
        h.insert(
            COOKIE,
            HeaderValue::from_static("hermes_session_at_123=a; hermes_session_rt_123=b; other=c"),
        );
        let patterns = vec![
            "hermes_session_at*".to_string(),
            "hermes_session_rt*".to_string(),
            "literal_cookie".to_string(),
        ];
        let matched = matching_cookies(&h, &["hermes_session_at*".to_string()]);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].0, "hermes_session_at_123");

        let cleared = expand_clear_cookie_names(&h, &patterns);
        assert!(cleared.contains(&"literal_cookie".to_string()));
        assert!(cleared.contains(&"hermes_session_at_123".to_string()));
        assert!(cleared.contains(&"hermes_session_rt_123".to_string()));
        assert!(!cleared.contains(&"other".to_string()));
    }

    #[test]
    fn rejects_crlf_and_invalid_cookie_names() {
        assert!(build_set_cookie("bad;name", "v", 60, "/", None, true, "Lax").is_none());
        assert!(build_set_cookie("ok", "bad\r\nval", 60, "/", None, true, "Lax").is_none());
        let val = build_clear_cookie("sso_session", "/", Some(".example.com"), true).unwrap();
        assert_eq!(
            val.to_str().unwrap(),
            "sso_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Domain=.example.com; Secure"
        );
    }
}
