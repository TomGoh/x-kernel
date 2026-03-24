use std::collections::HashMap;

use crate::protocol::ProxyResponse;

pub fn parse_http_response(raw: &[u8]) -> Result<ProxyResponse, String> {
    // Find header/body boundary
    let boundary = find_header_boundary(raw)
        .ok_or_else(|| "no \\r\\n\\r\\n boundary found in response".to_string())?;

    let header_bytes = &raw[..boundary];
    let body = raw[boundary + 4..].to_vec(); // skip \r\n\r\n

    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|e| format!("invalid UTF-8 in headers: {e}"))?;

    let mut lines = header_str.split("\r\n");

    // Parse status line: "HTTP/1.1 200 OK"
    let status_line = lines.next().ok_or("empty response")?;
    let status = parse_status_line(status_line)?;

    // Parse headers
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            headers.insert(
                key.trim().to_lowercase(),
                value.trim().to_string(),
            );
        }
    }

    Ok(ProxyResponse {
        status,
        headers,
        body,
    })
}

fn find_header_boundary(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_status_line(line: &str) -> Result<u16, String> {
    // "HTTP/1.1 200 OK" or "HTTP/1.0 404 Not Found"
    let parts: Vec<&str> = line.splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(format!("malformed status line: {line}"));
    }
    parts[1]
        .parse::<u16>()
        .map_err(|e| format!("invalid status code '{}': {e}", parts[1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_200_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"ok\": true}";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.headers["content-type"], "application/json");
        assert_eq!(resp.body, b"{\"ok\": true}");
    }

    #[test]
    fn parse_401_response() {
        let raw = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\n\r\n{\"error\":\"unauthorized\"}";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 401);
        assert_eq!(resp.body, b"{\"error\":\"unauthorized\"}");
    }

    #[test]
    fn parse_empty_body() {
        let raw = b"HTTP/1.1 204 No Content\r\n\r\n";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 204);
        assert!(resp.body.is_empty());
    }

    #[test]
    fn parse_missing_boundary() {
        let raw = b"HTTP/1.1 200 OK";
        let result = parse_http_response(raw);
        assert!(result.is_err());
    }
}
