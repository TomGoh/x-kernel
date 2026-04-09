//! TLS relay state machine for TEEC-multiplexed HTTPS proxying.
//!
//! Instead of the TA opening a direct vsock connection to a TLS forwarder,
//! this module drives rustls as a pure byte-in/byte-out state machine.
//! The CA handles all TCP I/O, feeding ciphertext to the TA via TEEC
//! round-trips and relaying ciphertext back to the external API server.
//!
//! Security: the CA only sees TLS ciphertext — the API key (injected as
//! an Authorization header) is encrypted inside the TEE before leaving.

use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::ClientConnection;

use crate::http_builder::{build_http_request, parse_url};
use crate::http_parser::parse_http_response;
use crate::protocol::{HttpMethod, ProxyResponse};

/// Max plaintext bytes returned per `CMD_RELAY_DATA` in SSE streaming mode.
/// The CA host uses a ~1 MiB TEEC output buffer; large single chunks can fail
/// the invoke or panic in the bridge, surfacing as `BIZ_ERR_TRANSPORT` and a
/// truncated UI reply.
const MAX_STREAMING_PLAINTEXT_PER_ROUND: usize = 512 * 1024;

/// Result of a single relay round-trip.
pub enum RelayResult {
    /// More data needed — send `tls_bytes_to_send` to the server, read
    /// the response, and call `process_relay` again.
    Continue {
        tls_bytes_to_send: Vec<u8>,
    },
    /// Decrypted plaintext available (SSE streaming mode).
    /// Write `plaintext` to the consumer immediately, send `tls_bytes_to_send`
    /// to the server, then read more and call `process_relay` again.
    Streaming {
        plaintext: Vec<u8>,
        tls_bytes_to_send: Vec<u8>,
    },
    /// Relay complete — the full HTTP response has been received and parsed.
    /// `tls_bytes_to_send` may contain final TLS data (e.g. close_notify).
    Done {
        response: ProxyResponse,
        tls_bytes_to_send: Vec<u8>,
    },
    /// Unrecoverable error during TLS or HTTP processing.
    Error {
        code: u32,
        message: String,
    },
}

/// Persistent state for a TLS relay session that spans multiple TEEC calls.
pub struct RelaySession {
    tls_conn: ClientConnection,
    http_request: Vec<u8>,
    request_sent: bool,
    /// Accumulated raw HTTP response (headers + body).
    response_buf: Vec<u8>,
    headers_complete: bool,
    content_length: Option<usize>,
    is_chunked: bool,
    body_bytes_received: usize,
    /// Detected from Content-Type: text/event-stream in response headers.
    is_streaming: bool,
    /// Whether we have already returned HTTP headers to the CA.
    headers_returned: bool,
    /// Queued SSE body bytes not yet returned to the CA (after chunking).
    streaming_plaintext_holdback: Vec<u8>,
}

/// Convert an [`HttpMethod`] enum variant to its HTTP/1.1 string representation.
fn method_str(m: &HttpMethod) -> &'static str {
    match m {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Delete => "DELETE",
        HttpMethod::Patch => "PATCH",
    }
}

impl RelaySession {
    /// Create a new relay session for the given HTTP request.
    ///
    /// # Logic
    /// 1. Parse the URL to extract host, port, and path.
    /// 2. Configure a rustls `ClientConnection` with Mozilla root certificates
    ///    (via `webpki-roots`), no client auth.
    /// 3. Build the raw HTTP/1.1 request bytes (via [`build_http_request`]).
    ///    These will be sent after the TLS handshake completes.
    /// 4. Call `write_tls()` to extract the initial TLS record (ClientHello).
    ///
    /// # Arguments
    /// * `method` - HTTP method (Get, Post, Put, Delete, Patch)
    /// * `url` - target HTTPS URL (e.g. "https://api.minimax.chat/v1/chat")
    /// * `headers` - HTTP headers (Authorization already injected by caller)
    /// * `body` - request body bytes
    ///
    /// # Returns
    /// `Ok((session, target, initial_tls))` where:
    /// - `session`: the `RelaySession` to use with [`process_relay`]
    /// - `target`: "host:port" string for the CA to TCP connect to
    /// - `initial_tls`: ClientHello bytes (~300-1500 bytes) for the CA to send
    ///
    /// `Err((code, message))` on failure (invalid server name, rustls init error).
    pub fn new(
        method: &HttpMethod,
        url: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Result<(Self, String, Vec<u8>), (u32, String)> {
        let parsed = parse_url(url);
        let target = format!("{}:{}", parsed.host, parsed.port);

        // Configure rustls with Mozilla root certificates
        let root_store = rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        );
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|e| (502u32, format!("invalid server name '{}': {e}", parsed.host)))?;

        let mut tls_conn = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| (502u32, format!("TLS connection init failed: {e}")))?;

        // Build the HTTP request to send after TLS handshake completes
        let http_request = build_http_request(method_str(method), url, headers, body);

        // Extract initial TLS bytes (ClientHello)
        let mut initial_bytes = Vec::new();
        tls_conn
            .write_tls(&mut initial_bytes)
            .map_err(|e| (502u32, format!("TLS write_tls failed: {e}")))?;

        eprintln!("relay: created session for {target} ({} bytes ClientHello)", initial_bytes.len());

        let session = Self {
            tls_conn,
            http_request,
            request_sent: false,
            response_buf: Vec::with_capacity(4096),
            headers_complete: false,
            content_length: None,
            is_chunked: false,
            body_bytes_received: 0,
            is_streaming: false,
            headers_returned: false,
            streaming_plaintext_holdback: Vec::new(),
        };

        Ok((session, target, initial_bytes))
    }

    /// Process one relay round-trip.
    ///
    /// Called once per `CMD_RELAY_DATA` TEEC invocation.  Feeds ciphertext
    /// from the server into rustls, advances the TLS state machine, and
    /// returns the appropriate result.
    ///
    /// # Steps (executed in order)
    /// 1. Feed `server_data` ciphertext into `tls_conn.read_tls()`.
    /// 2. Call `process_new_packets()` to decrypt buffered TLS records.
    /// 3. If TLS handshake just completed and HTTP request not yet sent,
    ///    write the prepared HTTP request via `tls_conn.writer()`.
    /// 4. Read any available decrypted plaintext from `tls_conn.reader()`
    ///    into a local `plaintext_chunk` buffer.
    /// 5. If headers not yet parsed, feed plaintext to `accumulate_response()`
    ///    which detects Content-Type/Content-Length/Transfer-Encoding.
    /// 6. Extract outgoing TLS bytes via `write_tls()` (handshake finish,
    ///    encrypted HTTP request, close_notify, etc.).
    /// 7. **Streaming path** (if `Content-Type: text/event-stream` detected):
    ///    return decrypted plaintext immediately as `Streaming`.  First call
    ///    includes HTTP headers; subsequent calls return only body chunks.
    ///    On EOF: return `Done` with empty ProxyResponse.
    /// 8. **Non-streaming path**: accumulate body bytes and check completeness
    ///    (Content-Length matched, chunked terminator, or EOF).  When complete,
    ///    parse full response via `parse_http_response()` and return `Done`.
    ///
    /// # Arguments
    /// * `server_data` - ciphertext bytes from the TCP server.
    /// * `tcp_eof` - `true` only when the CA has reached end-of-stream on the
    ///   upstream TCP socket (its `read` returned 0). Must be `false` for
    ///   empty `server_data` used to pump rustls without new ciphertext.
    ///
    /// # Returns
    /// - `Continue { tls_bytes_to_send }` — send these bytes to the server
    /// - `Streaming { plaintext, tls_bytes_to_send }` — decrypted SSE data
    /// - `Done { response, tls_bytes_to_send }` — complete response
    /// - `Error { code, message }` — unrecoverable TLS/HTTP error
    pub fn process_relay(&mut self, server_data: &[u8], tcp_eof: bool) -> RelayResult {
        let is_eof = tcp_eof;

        // 1. Feed ALL server ciphertext to rustls.
        //    read_tls() may consume only one TLS record per call, so we loop
        //    until the cursor is fully consumed.  This is critical when multiple
        //    TLS records arrive in a single TCP read (common with serve mode).
        if !is_eof {
            let mut cursor = Cursor::new(server_data);
            while (cursor.position() as usize) < server_data.len() {
                match self.tls_conn.read_tls(&mut cursor) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) => {
                        return RelayResult::Error {
                            code: 502,
                            message: format!("TLS read_tls failed: {e}"),
                        };
                    }
                }
            }
        }

        // 2. Process received TLS records → decrypts into plaintext buffer
        match self.tls_conn.process_new_packets() {
            Ok(_) => {}
            Err(e) => {
                return RelayResult::Error {
                    code: 502,
                    message: format!("TLS process_new_packets failed: {e}"),
                };
            }
        }

        // 3. If handshake complete and request not yet sent, write the HTTP request.
        //    For large requests (>16KB), rustls' internal plaintext buffer fills up
        //    and write_all fails.  We write in chunks, using write() (not write_all)
        //    which returns the number of bytes accepted, then drain encrypted data
        //    via write_tls to make room for the next chunk.
        //    Accumulated TLS bytes are prepended to the output in step 6.
        let mut early_tls_out = Vec::new();
        if !self.tls_conn.is_handshaking() && !self.request_sent {
            eprintln!("relay: handshake complete, sending HTTP request ({} bytes)", self.http_request.len());
            let mut offset = 0;
            while offset < self.http_request.len() {
                let chunk = &self.http_request[offset..];
                match self.tls_conn.writer().write(chunk) {
                    Ok(0) => {
                        // Writer full — drain TLS output and retry
                        self.tls_conn.write_tls(&mut early_tls_out)
                            .map_err(|e| RelayResult::Error {
                                code: 502,
                                message: format!("TLS drain failed: {e}"),
                            }).ok();
                    }
                    Ok(n) => {
                        offset += n;
                        // Drain after each successful write to keep buffer low
                        let _ = self.tls_conn.write_tls(&mut early_tls_out);
                    }
                    Err(e) => {
                        return RelayResult::Error {
                            code: 502,
                            message: format!("TLS write request failed at {offset}/{}: {e}", self.http_request.len()),
                        };
                    }
                }
            }
            self.request_sent = true;
            eprintln!("relay: HTTP request encrypted, {} bytes TLS output", early_tls_out.len());
        }

        // 4. Read any available decrypted application data into a local buffer.
        //    Streaming body (after headers) is queued in `streaming_plaintext_holdback`
        //    and returned in <= MAX_STREAMING_PLAINTEXT_PER_ROUND slices so TEEC memref
        //    stays within the CA buffer limit.
        let mut plaintext_chunk = Vec::new();
        if self.request_sent {
            let mut buf = [0u8; 16384];
            if self.is_streaming && self.headers_complete && self.headers_returned {
                let start_len = self.streaming_plaintext_holdback.len();
                loop {
                    match self.tls_conn.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            self.streaming_plaintext_holdback.extend_from_slice(&buf[..n]);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                        Err(e) => {
                            return RelayResult::Error {
                                code: 502,
                                message: format!("TLS reader failed: {e}"),
                            };
                        }
                    }
                    if self.streaming_plaintext_holdback.len() - start_len
                        >= MAX_STREAMING_PLAINTEXT_PER_ROUND
                    {
                        break;
                    }
                }
            } else {
                loop {
                    match self.tls_conn.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => plaintext_chunk.extend_from_slice(&buf[..n]),
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                        Err(e) => {
                            return RelayResult::Error {
                                code: 502,
                                message: format!("TLS reader failed: {e}"),
                            };
                        }
                    }
                }
            }
        }

        // 5. Feed plaintext to header parser if headers not yet complete
        if !self.headers_complete && !plaintext_chunk.is_empty() {
            self.accumulate_response(&plaintext_chunk);
        }

        // 6. Extract outgoing TLS bytes BEFORE checking completeness.
        //    Include any TLS bytes accumulated during chunked request writing (step 3).
        let mut tls_out = early_tls_out;
        if let Err(e) = self.tls_conn.write_tls(&mut tls_out) {
            return RelayResult::Error {
                code: 502,
                message: format!("TLS write_tls failed: {e}"),
            };
        }

        // 7. STREAMING PATH: return decrypted plaintext progressively
        if self.is_streaming && self.headers_complete {
            if !self.headers_returned {
                // First streaming response: send response_buf which contains
                // HTTP headers + any initial body that arrived in the same
                // TLS record.  plaintext_chunk was already consumed by
                // accumulate_response() in step 5, so response_buf is
                // the authoritative source — don't append plaintext_chunk.
                self.headers_returned = true;
                let rb_len = self.response_buf.len();
                if rb_len <= MAX_STREAMING_PLAINTEXT_PER_ROUND {
                    eprintln!(
                        "relay: streaming started, sending {} bytes (headers + initial body)",
                        rb_len
                    );
                    return RelayResult::Streaming {
                        plaintext: self.response_buf.clone(),
                        tls_bytes_to_send: tls_out,
                    };
                }
                let first = self.response_buf[..MAX_STREAMING_PLAINTEXT_PER_ROUND].to_vec();
                self.streaming_plaintext_holdback
                    .extend_from_slice(&self.response_buf[MAX_STREAMING_PLAINTEXT_PER_ROUND..]);
                eprintln!(
                    "relay: streaming started, sending {} bytes (headers + initial body, {} bytes queued)",
                    first.len(),
                    self.streaming_plaintext_holdback.len()
                );
                return RelayResult::Streaming {
                    plaintext: first,
                    tls_bytes_to_send: tls_out,
                };
            }

            // Body chunks: drain holdback in bounded slices for TEEC memref limits.
            if !self.streaming_plaintext_holdback.is_empty() {
                let take = std::cmp::min(
                    MAX_STREAMING_PLAINTEXT_PER_ROUND,
                    self.streaming_plaintext_holdback.len(),
                );
                let chunk = self.streaming_plaintext_holdback.drain(..take).collect::<Vec<u8>>();
                return RelayResult::Streaming {
                    plaintext: chunk,
                    tls_bytes_to_send: tls_out,
                };
            }

            // No queued body: TCP EOF means the stream is finished once rustls has
            // nothing left to decrypt (empty holdback after reads above).
            if is_eof {
                eprintln!("relay: stream ended (EOF)");
                return RelayResult::Done {
                    response: ProxyResponse {
                        status: 200,
                        headers: HashMap::new(),
                        body: Vec::new(),
                    },
                    tls_bytes_to_send: tls_out,
                };
            }

            // Need more ciphertext from the CA / TCP
            return RelayResult::Continue {
                tls_bytes_to_send: tls_out,
            };
        }

        // 8. NON-STREAMING PATH: accumulate body and check completeness
        if self.headers_complete && !plaintext_chunk.is_empty() {
            self.accumulate_response(&plaintext_chunk);
        }

        if self.is_response_complete(is_eof) {
            eprintln!("relay: response complete ({} bytes)", self.response_buf.len());
            return match parse_http_response(&self.response_buf) {
                Ok(response) => RelayResult::Done {
                    response,
                    tls_bytes_to_send: tls_out,
                },
                Err(e) => RelayResult::Error {
                    code: 502,
                    message: format!("HTTP response parse failed: {e}"),
                },
            };
        }

        RelayResult::Continue {
            tls_bytes_to_send: tls_out,
        }
    }

    /// Accumulate raw HTTP response bytes and parse headers when complete.
    ///
    /// Appends `data` to `response_buf`.  When the `\r\n\r\n` header boundary
    /// is found, scans headers to extract:
    /// - `Content-Length` → `self.content_length` (for non-streaming completeness)
    /// - `Transfer-Encoding: chunked` → `self.is_chunked`
    /// - `Content-Type: text/event-stream` → `self.is_streaming` (enables SSE mode)
    ///
    /// After headers are parsed, subsequent calls only increment `body_bytes_received`.
    ///
    /// # Arguments
    /// * `data` - newly decrypted HTTP response bytes
    fn accumulate_response(&mut self, data: &[u8]) {
        self.response_buf.extend_from_slice(data);

        if !self.headers_complete {
            // Look for \r\n\r\n boundary
            if let Some(pos) = self.response_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                self.headers_complete = true;
                let header_section = &self.response_buf[..pos];
                let header_str = String::from_utf8_lossy(header_section);

                // Extract Content-Length, Transfer-Encoding, and Content-Type
                for line in header_str.lines() {
                    let lower = line.to_lowercase();
                    if lower.starts_with("content-length:") {
                        self.content_length = lower
                            .trim_start_matches("content-length:")
                            .trim()
                            .parse::<usize>()
                            .ok();
                    } else if lower.starts_with("transfer-encoding:") {
                        let val = lower.trim_start_matches("transfer-encoding:").trim();
                        if val.contains("chunked") {
                            self.is_chunked = true;
                        }
                    } else if lower.starts_with("content-type:") {
                        let val = lower.trim_start_matches("content-type:").trim();
                        if val.contains("text/event-stream") {
                            self.is_streaming = true;
                        }
                    }
                }

                // Body starts after \r\n\r\n
                self.body_bytes_received = self.response_buf.len() - (pos + 4);

                eprintln!(
                    "relay: headers complete, content-length={:?}, chunked={}, streaming={}, body so far={}",
                    self.content_length, self.is_chunked, self.is_streaming, self.body_bytes_received
                );
            }
        } else {
            self.body_bytes_received += data.len();
        }
    }

    /// Check whether the full HTTP response has been received.
    ///
    /// Three completion strategies:
    /// 1. `Content-Length` present → complete when `body_bytes_received >= cl`
    /// 2. `Transfer-Encoding: chunked` → complete when `0\r\n\r\n` terminator found
    /// 3. Neither → complete only when server closes connection (EOF)
    ///
    /// # Arguments
    /// * `is_eof` - true if the CA sent an empty slice (TCP connection closed)
    ///
    /// # Returns
    /// `true` if the response is fully received and ready to parse.
    fn is_response_complete(&self, is_eof: bool) -> bool {
        if !self.headers_complete {
            return false;
        }
        if let Some(cl) = self.content_length {
            // Known length: complete when we have enough body bytes
            self.body_bytes_received >= cl
        } else if self.is_chunked {
            // Chunked encoding: complete when the final "0\r\n\r\n" terminator
            // appears in the body portion of the response buffer
            self.response_buf.windows(5).any(|w| w == b"0\r\n\r\n")
        } else {
            // No Content-Length and not chunked: complete when server closes (EOF)
            is_eof
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    /// Simulate the CA relay loop: drive a RelaySession over a real TCP
    /// connection.  This is exactly what `relay_loop` in the CA does, minus
    /// the TEEC serialization layer.
    fn run_relay_loop(
        method: &HttpMethod,
        url: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Result<ProxyResponse, String> {
        let (mut session, target, initial_tls) =
            RelaySession::new(method, url, headers, body)
                .map_err(|(_, msg)| msg)?;

        let mut tcp = TcpStream::connect(&target)
            .map_err(|e| format!("TCP connect to {target}: {e}"))?;
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .map_err(|e| format!("set_read_timeout: {e}"))?;

        // Send initial TLS bytes (ClientHello)
        use std::io::Write as _;
        tcp.write_all(&initial_tls)
            .map_err(|e| format!("TCP write ClientHello: {e}"))?;

        let mut read_buf = vec![0u8; 65536];
        let mut stream_buf = Vec::new();
        let mut saw_eof = false;

        for round in 1..=50 {
            use std::io::Read as _;
            let n = tcp.read(&mut read_buf).map_err(|e| format!("TCP read: {e}"))?;

            if n == 0 {
                if saw_eof {
                    return Err("server closed before relay completed".into());
                }
                saw_eof = true;
            } else {
                saw_eof = false;
            }

            eprintln!("  test relay round {round}: server→ {n} bytes{}", if n == 0 { " (EOF)" } else { "" });

            match session.process_relay(&read_buf[..n], n == 0) {
                RelayResult::Continue { tls_bytes_to_send } => {
                    if !tls_bytes_to_send.is_empty() {
                        tcp.write_all(&tls_bytes_to_send)
                            .map_err(|e| format!("TCP write: {e}"))?;
                        eprintln!("  test relay round {round}: →server {} bytes", tls_bytes_to_send.len());
                    }
                }
                RelayResult::Streaming { plaintext, tls_bytes_to_send } => {
                    eprintln!("  test relay round {round}: streaming {} plaintext bytes", plaintext.len());
                    if !tls_bytes_to_send.is_empty() {
                        tcp.write_all(&tls_bytes_to_send)
                            .map_err(|e| format!("TCP write: {e}"))?;
                    }
                    // In a real CA, this would go to stdout.
                    // For testing, we just accumulate.
                    stream_buf.extend_from_slice(&plaintext);
                }
                RelayResult::Done { response, tls_bytes_to_send } => {
                    if !tls_bytes_to_send.is_empty() {
                        let _ = tcp.write_all(&tls_bytes_to_send);
                    }
                    eprintln!("  test relay done in round {round}: HTTP {}", response.status);
                    return Ok(response);
                }
                RelayResult::Error { code, message } => {
                    return Err(format!("relay error (code={code}): {message}"));
                }
            }
        }

        Err("relay did not complete within 50 rounds".into())
    }

    #[test]
    fn relay_session_creates_nonempty_client_hello() {
        let headers = HashMap::from([("Content-Type".into(), "application/json".into())]);
        let (_, target, initial_tls) =
            RelaySession::new(&HttpMethod::Get, "https://example.com/test", &headers, b"")
                .expect("session creation should succeed");
        assert_eq!(target, "example.com:443");
        assert!(!initial_tls.is_empty(), "ClientHello should be non-empty");
        // TLS record starts with 0x16 (handshake content type)
        assert_eq!(initial_tls[0], 0x16, "should start with TLS handshake record type");
    }

    /// Test the full relay state machine against a real HTTPS server.
    /// Uses httpbin.org which requires no API key.
    #[test]
    #[ignore] // requires network access
    fn relay_e2e_httpbin_get() {
        let headers = HashMap::from([
            ("Accept".into(), "application/json".into()),
        ]);
        let resp = run_relay_loop(
            &HttpMethod::Get,
            "https://httpbin.org/get",
            &headers,
            b"",
        )
        .expect("relay loop should succeed");

        assert_eq!(resp.status, 200);
        let body = std::str::from_utf8(&resp.body).expect("body should be UTF-8");
        eprintln!("httpbin response body:\n{body}");
        assert!(body.contains("\"url\""), "httpbin /get should return url field");
    }

    /// Test the full relay with a POST request to minimax.
    /// Requires the minimax API key from keys.json.
    #[test]
    #[ignore] // requires network + valid API key
    fn relay_e2e_minimax_chat() {
        // Load key from keys.json (same path the TA uses at build time)
        let keys_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("keys.json");
        let keys_content = std::fs::read_to_string(&keys_path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", keys_path.display()));
        let keys: HashMap<String, serde_json::Value> =
            serde_json::from_str(&keys_content).expect("keys.json parse failed");
        let api_key = keys["0"]["key"].as_str().expect("slot 0 key missing");

        // Simulate what prepare_proxy_request does: inject Authorization header
        let mut headers = HashMap::new();
        headers.insert("Content-Type".into(), "application/json".into());
        headers.insert("Authorization".into(), format!("Bearer {api_key}"));

        let body = serde_json::json!({
            "model": "MiniMax-Text-01",
            "messages": [
                {"role": "user", "content": "respond with exactly: hello from TEE relay"}
            ],
            "max_tokens": 32
        });
        let body_bytes = serde_json::to_vec(&body).unwrap();

        let resp = run_relay_loop(
            &HttpMethod::Post,
            "https://api.minimax.chat/v1/text/chatcompletion_v2",
            &headers,
            &body_bytes,
        )
        .expect("relay loop should succeed");

        eprintln!("minimax HTTP status: {}", resp.status);
        let body_str = std::str::from_utf8(&resp.body).unwrap_or("<binary>");
        eprintln!("minimax response body:\n{body_str}");

        // The API should return 200 with a valid key, or 401/400 otherwise
        // Either way, getting a parseable HTTP response proves the relay works
        assert!(
            resp.status == 200 || resp.status == 401 || resp.status == 400,
            "expected HTTP 200/401/400, got {}",
            resp.status
        );
    }
}
