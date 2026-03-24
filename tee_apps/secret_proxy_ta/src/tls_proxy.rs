use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::Arc;

use rustls::pki_types::ServerName;

use crate::http_builder::{build_http_request, parse_url};
use crate::http_parser::parse_http_response;
use crate::protocol::{HttpMethod, ProxyResponse};
use crate::vsock::VsockStream;

const FORWARDER_CID: u32 = 2;    // VMADDR_CID_HOST — forwarder runs on Linux host
const FORWARDER_PORT: u32 = 5001;

fn method_str(m: &HttpMethod) -> &'static str {
    match m {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Delete => "DELETE",
        HttpMethod::Patch => "PATCH",
    }
}

/// Execute an HTTP request by:
/// 1. Connecting to the TlsForwarder via vsock
/// 2. Telling it which host:port to relay to
/// 3. Performing TLS handshake + encrypted HTTP through rustls
/// 4. Decrypting the response
///
/// The forwarder only sees TLS ciphertext — it cannot read the Authorization header.
pub fn execute_via_tls_forwarder(
    method: &HttpMethod,
    url: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> Result<ProxyResponse, (u32, String)> {
    // Catch panics from rustls/ring (may panic in x-kernel if syscall not fully supported)
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        execute_via_tls_forwarder_inner(method, url, headers, body)
    }));

    match result {
        Ok(inner_result) => inner_result,
        Err(panic_info) => {
            let msg = if let Some(s) = panic_info.downcast_ref::<&str>() {
                format!("TLS panic: {s}")
            } else if let Some(s) = panic_info.downcast_ref::<String>() {
                format!("TLS panic: {s}")
            } else {
                "TLS panic: unknown cause (possibly ring crypto or getrandom)".to_string()
            };
            eprintln!("SecretProxyTA: {msg}");
            Err((502, msg))
        }
    }
}

fn execute_via_tls_forwarder_inner(
    method: &HttpMethod,
    url: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> Result<ProxyResponse, (u32, String)> {
    let parsed = parse_url(url);

    eprintln!("TLS-proxy: step 1 - connecting to forwarder via vsock");

    // 1. Connect to forwarder via vsock (x-kernel kernel handles AF_VSOCK)
    let mut vsock = VsockStream::connect(FORWARDER_CID, FORWARDER_PORT)
        .map_err(|e| (502u32, format!("vsock connect to forwarder failed: {e}")))?;

    eprintln!("TLS-proxy: step 2 - sending target header: {}:{}", parsed.host, parsed.port);

    // 2. Send target header so forwarder knows where to TCP connect
    let target_header = format!("{}:{}\n", parsed.host, parsed.port);
    vsock
        .write_all(target_header.as_bytes())
        .map_err(|e| (502u32, format!("failed to send target header: {e}")))?;

    eprintln!("TLS-proxy: step 3 - configuring rustls");

    // 3. Configure rustls with Mozilla root certificates
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|e| (502u32, format!("invalid server name '{}': {e}", parsed.host)))?;

    eprintln!("TLS-proxy: step 4 - creating TLS connection");

    let tls_conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| (502u32, format!("TLS connection init failed: {e}")))?;

    eprintln!("TLS-proxy: step 5 - wrapping vsock in StreamOwned");

    // 4. Wrap vsock in rustls StreamOwned — all subsequent I/O is TLS-encrypted
    let mut tls_stream = rustls::StreamOwned::new(tls_conn, vsock);

    eprintln!("TLS-proxy: step 6 - building HTTP request");

    // 5. Build raw HTTP/1.1 request and write through TLS (auto-encrypts)
    let http_request = build_http_request(method_str(method), url, headers, body);

    eprintln!("TLS-proxy: step 7 - writing through TLS ({} bytes)", http_request.len());

    tls_stream
        .write_all(&http_request)
        .map_err(|e| (502u32, format!("TLS write failed: {e}")))?;

    eprintln!("TLS-proxy: step 8 - flushing TLS");

    tls_stream
        .flush()
        .map_err(|e| (502u32, format!("TLS flush failed: {e}")))?;

    eprintln!("TLS-proxy: step 9 - reading TLS response headers");

    // 6. Read HTTP response headers byte-by-byte until \r\n\r\n
    let mut header_buf = Vec::with_capacity(4096);
    let mut one = [0u8; 1];
    loop {
        match tls_stream.read(&mut one) {
            Ok(0) => break, // EOF
            Ok(_) => {
                header_buf.push(one[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
                if header_buf.len() > 64 * 1024 {
                    return Err((502, "response headers too large".into()));
                }
            }
            Err(e) => return Err((502, format!("TLS header read failed: {e}"))),
        }
    }

    let header_str = String::from_utf8_lossy(&header_buf);
    eprintln!("TLS-proxy: step 9b - got headers ({} bytes)", header_buf.len());

    // 7. Parse Content-Length from headers to know how much body to read
    let content_length = header_str
        .lines()
        .find_map(|line| {
            let lower = line.to_lowercase();
            if lower.starts_with("content-length:") {
                lower.trim_start_matches("content-length:").trim().parse::<usize>().ok()
            } else {
                None
            }
        });

    // 8. Read body based on Content-Length (or read in chunks with timeout)
    let body = if let Some(len) = content_length {
        eprintln!("TLS-proxy: step 9c - reading body ({len} bytes)");
        let mut body = vec![0u8; len];
        tls_stream.read_exact(&mut body)
            .map_err(|e| (502u32, format!("TLS body read failed: {e}")))?;
        body
    } else {
        // No Content-Length — read chunked or until server closes.
        // Use a bounded read to avoid infinite blocking.
        eprintln!("TLS-proxy: step 9c - reading body (no content-length, bounded read)");
        let mut body = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut total = 0usize;
        loop {
            match tls_stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    body.extend_from_slice(&chunk[..n]);
                    total += n;
                    if total > 10 * 1024 * 1024 {
                        break; // 10MB limit
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => break,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err((502, format!("TLS body read failed: {e}"))),
            }
        }
        body
    };

    // 9. Combine headers + body and parse
    let mut response_bytes = header_buf;
    response_bytes.extend_from_slice(&body);

    eprintln!("TLS-proxy: step 10 - parsing HTTP response ({} bytes total)", response_bytes.len());

    // 10. Parse raw HTTP response into ProxyResponse
    parse_http_response(&response_bytes)
        .map_err(|e| (502u32, format!("HTTP response parse failed: {e}")))
}
