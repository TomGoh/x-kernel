//! HTTP/1.1 request construction utilities.
//!
//! Used by both the TEEC relay (`relay.rs`) and the legacy vsock-forwarder
//! (`tls_proxy.rs`) to build raw HTTP/1.1 request bytes that are then
//! encrypted by rustls and sent to the LLM API server.

use std::collections::HashMap;

/// Components extracted from a URL string.
pub struct ParsedUrl {
    /// Hostname without scheme (e.g. "api.minimax.chat")
    pub host: String,
    /// Port number (defaults to 443 for https, 80 for http)
    pub port: u16,
    /// Path including leading slash (e.g. "/v1/text/chatcompletion_v2")
    pub path: String,
}

/// Parse a URL into host, port, and path components.
///
/// Handles `https://`, `http://`, and bare URLs.  If the port is not
/// explicitly specified, defaults to 443 (https) or 80 (http).
///
/// # Arguments
/// * `url` - full URL string (e.g. "https://api.minimax.chat/v1/chat")
///
/// # Returns
/// A [`ParsedUrl`] with the extracted components.
///
/// # Examples
/// ```text
/// parse_url("https://api.minimax.chat/v1/chat")
///   → ParsedUrl { host: "api.minimax.chat", port: 443, path: "/v1/chat" }
///
/// parse_url("https://localhost:8443/api")
///   → ParsedUrl { host: "localhost", port: 8443, path: "/api" }
/// ```
pub fn parse_url(url: &str) -> ParsedUrl {
    // Strip scheme
    let without_scheme = if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else if let Some(rest) = url.strip_prefix("http://") {
        rest
    } else {
        url
    };

    // Split host and path
    let (host_port, path) = match without_scheme.find('/') {
        Some(i) => (&without_scheme[..i], &without_scheme[i..]),
        None => (without_scheme, "/"),
    };

    // Split host and port
    let (host, port) = match host_port.rfind(':') {
        Some(i) => {
            let port_str = &host_port[i + 1..];
            match port_str.parse::<u16>() {
                Ok(p) => (&host_port[..i], p),
                Err(_) => (host_port, if url.starts_with("https") { 443 } else { 80 }),
            }
        }
        None => (host_port, if url.starts_with("https") { 443 } else { 80 }),
    };

    ParsedUrl {
        host: host.to_string(),
        port,
        path: path.to_string(),
    }
}

/// Build a raw HTTP/1.1 request as a byte vector.
///
/// Constructs the request line, Host header, user-provided headers,
/// Content-Length (if body is non-empty), and `Connection: close`.
///
/// **Important**: Callers must NOT include `Content-Length` in the `headers`
/// map — this function adds it automatically based on `body.len()`.
/// `Connection: close` is always appended, so each request uses a fresh
/// TCP+TLS connection (no keep-alive).
///
/// # Arguments
/// * `method` - HTTP method string ("GET", "POST", etc.)
/// * `url` - full URL (used to extract host and path via [`parse_url`])
/// * `headers` - HTTP headers to include (e.g. Content-Type, Authorization)
/// * `body` - request body bytes (empty for GET requests)
///
/// # Returns
/// Complete HTTP/1.1 request as bytes, ready to write to a TLS stream.
///
/// # Example output
/// ```text
/// POST /v1/chat HTTP/1.1\r\n
/// Host: api.minimax.chat\r\n
/// Content-Type: application/json\r\n
/// Authorization: Bearer sk-...\r\n
/// Content-Length: 185\r\n
/// Connection: close\r\n
/// \r\n
/// {"model":"MiniMax-Text-01",...}
/// ```
pub fn build_http_request(
    method: &str,
    url: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> Vec<u8> {
    let parsed = parse_url(url);

    let mut req = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, parsed.path, parsed.host);
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");

    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_https_url() {
        let p = parse_url("https://api.minimax.chat/v1/chat");
        assert_eq!(p.host, "api.minimax.chat");
        assert_eq!(p.port, 443);
        assert_eq!(p.path, "/v1/chat");
    }

    #[test]
    fn parse_url_with_port() {
        let p = parse_url("https://localhost:8443/api");
        assert_eq!(p.host, "localhost");
        assert_eq!(p.port, 8443);
        assert_eq!(p.path, "/api");
    }

    #[test]
    fn parse_url_no_path() {
        let p = parse_url("https://example.com");
        assert_eq!(p.host, "example.com");
        assert_eq!(p.path, "/");
    }

    #[test]
    fn build_post_request() {
        let mut headers = HashMap::new();
        headers.insert("Content-Type".into(), "application/json".into());
        headers.insert("Authorization".into(), "Bearer sk-test".into());
        let body = b"{\"model\":\"test\"}";
        let raw = build_http_request("POST", "https://api.minimax.chat/v1/chat", &headers, body);
        let s = String::from_utf8(raw).unwrap();

        assert!(s.starts_with("POST /v1/chat HTTP/1.1\r\n"));
        assert!(s.contains("Host: api.minimax.chat\r\n"));
        assert!(s.contains("Authorization: Bearer sk-test\r\n"));
        assert!(s.contains("Content-Length: 16\r\n"));
        assert!(s.contains("Connection: close\r\n"));
        assert!(s.ends_with("\r\n{\"model\":\"test\"}"));
    }

    #[test]
    fn build_get_request_no_body() {
        let headers = HashMap::new();
        let raw = build_http_request("GET", "https://api.moonshot.cn/v1/models", &headers, b"");
        let s = String::from_utf8(raw).unwrap();

        assert!(s.starts_with("GET /v1/models HTTP/1.1\r\n"));
        assert!(s.contains("Host: api.moonshot.cn\r\n"));
        assert!(!s.contains("Content-Length"));
        assert!(s.ends_with("\r\n\r\n"));
    }
}
