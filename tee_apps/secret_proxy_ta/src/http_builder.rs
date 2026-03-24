use std::collections::HashMap;

pub struct ParsedUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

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
