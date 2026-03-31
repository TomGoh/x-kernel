//! HTTP/1.1 response parsing utilities.
//!
//! Parses raw HTTP response bytes (headers + body) into a [`ProxyResponse`]
//! struct.  Used by the TEEC relay (non-streaming path) and the legacy
//! vsock-forwarder path to convert decrypted response bytes into a
//! structured format for return to the CA.

use std::collections::HashMap;

use crate::protocol::ProxyResponse;

/// Parse a raw HTTP/1.1 response into a [`ProxyResponse`].
///
/// # Logic
/// 1. Scan for the `\r\n\r\n` header/body boundary.
/// 2. Parse the status line (e.g. "HTTP/1.1 200 OK") to extract the status code.
/// 3. Parse each header line into a key-value pair.  Keys are lowercased
///    for case-insensitive lookup (e.g. "Content-Type" → "content-type").
/// 4. Everything after the `\r\n\r\n` boundary is the response body.
///
/// # Arguments
/// * `raw` - complete HTTP response bytes (headers + body)
///
/// # Returns
/// `Ok(ProxyResponse)` with status, headers (lowercase keys), and body bytes.
/// `Err(String)` if the response is malformed (no boundary, invalid status line).
///
/// # Note
/// This function expects the FULL response (not chunked-decoded).  For
/// `Transfer-Encoding: chunked` responses, the caller must either accumulate
/// all chunks first or use the streaming path (which bypasses this parser).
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

/// Find the position of the `\r\n\r\n` boundary between headers and body.
/// Returns the byte offset of the first `\r` in the sequence, or None.
fn find_header_boundary(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Extract the HTTP status code from a status line like "HTTP/1.1 200 OK".
/// Returns the numeric status code (e.g. 200, 401, 502).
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
