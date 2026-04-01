use std::collections::HashMap;

use crate::key_store::KeyStore;
use crate::protocol::{HttpMethod, ProxyRequest, ProxyResponse, ServerMessage};
use crate::whitelist::Whitelist;

/// Validated and prepared proxy request data, ready for execution.
pub struct PreparedRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// Validate a proxy request (whitelist + key lookup) and inject the
/// Authorization header.  Returns prepared data without executing the
/// HTTP call — the caller decides how to execute (relay, vsock, ureq).
pub fn prepare_proxy_request(
    req: ProxyRequest,
    keys: &KeyStore,
    whitelist: &Whitelist,
) -> Result<PreparedRequest, ServerMessage> {
    // 1. Whitelist check
    if !whitelist.is_allowed(&req.endpoint_url) {
        return Err(ServerMessage::Error {
            code: 403,
            message: format!("endpoint not in whitelist: {}", req.endpoint_url),
        });
    }

    // 2. Key lookup
    let slot = match keys.get(req.key_id) {
        Some(s) => s,
        None => {
            return Err(ServerMessage::Error {
                code: 404,
                message: format!("key slot {} not found", req.key_id),
            });
        }
    };

    // Resolve body first — prefer base64 encoding if available (smaller TEEC payload).
    let body = req.resolve_body().map_err(|e| {
        ServerMessage::Error { code: 400, message: format!("body decode error: {e}") }
    })?;

    // 3. Inject API key header — format depends on provider.
    let mut headers = req.headers;
    match slot.provider.as_str() {
        "anthropic" | "minimax-anthropic" => {
            headers.insert("x-api-key".into(), slot.key.clone());
        }
        _ => {
            headers.insert("Authorization".into(), format!("Bearer {}", slot.key));
        }
    }

    let method = req.method;
    let url = req.endpoint_url;

    Ok(PreparedRequest {
        method,
        url,
        headers,
        body,
    })
}

/// Public entry point — uses ureq for direct HTTP (host testing).
#[cfg(feature = "direct-http")]
pub fn handle_proxy(
    req: ProxyRequest,
    keys: &KeyStore,
    whitelist: &Whitelist,
) -> ServerMessage {
    handle_proxy_with(req, keys, whitelist, execute_request_ureq)
}

/// Public entry point — uses TLS-over-vsock via forwarder (legacy vsock-forwarder mode).
#[cfg(all(feature = "vsock-forwarder", not(feature = "direct-http")))]
pub fn handle_proxy(
    req: ProxyRequest,
    keys: &KeyStore,
    whitelist: &Whitelist,
) -> ServerMessage {
    handle_proxy_with(req, keys, whitelist, crate::tls_proxy::execute_via_tls_forwarder)
}

/// Testable core with injected executor.
pub fn handle_proxy_with<F>(
    req: ProxyRequest,
    keys: &KeyStore,
    whitelist: &Whitelist,
    executor: F,
) -> ServerMessage
where
    F: FnOnce(&HttpMethod, &str, &HashMap<String, String>, &[u8]) -> Result<ProxyResponse, (u32, String)>,
{
    match prepare_proxy_request(req, keys, whitelist) {
        Ok(prepared) => {
            match executor(&prepared.method, &prepared.url, &prepared.headers, &prepared.body) {
                Ok(response) => ServerMessage::ProxyResponse(response),
                Err((code, message)) => ServerMessage::Error { code, message },
            }
        }
        Err(err) => err,
    }
}

// --- ureq-based executor (Phase 2 backward compatibility, host testing) ---

#[cfg(feature = "direct-http")]
const MAX_RESPONSE_BODY: u64 = 10 * 1024 * 1024;

#[cfg(feature = "direct-http")]
fn execute_request_ureq(
    method: &HttpMethod,
    url: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> Result<ProxyResponse, (u32, String)> {
    use std::io::Read;

    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(30))
        .build();

    let mut request = match method {
        HttpMethod::Get => agent.get(url),
        HttpMethod::Post => agent.post(url),
        HttpMethod::Put => agent.put(url),
        HttpMethod::Delete => agent.delete(url),
        HttpMethod::Patch => agent.request("PATCH", url),
    };

    for (k, v) in headers {
        request = request.set(k, v);
    }

    let result = match method {
        HttpMethod::Get | HttpMethod::Delete => request.call(),
        _ => request.send_bytes(body),
    };

    match result {
        Ok(resp) => read_ureq_response(resp),
        Err(ureq::Error::Status(_code, resp)) => read_ureq_response(resp),
        Err(ureq::Error::Transport(t)) => Err((502, format!("transport error: {t}"))),
    }
}

#[cfg(feature = "direct-http")]
fn read_ureq_response(resp: ureq::Response) -> Result<ProxyResponse, (u32, String)> {
    use std::io::Read;

    let status = resp.status();
    let mut resp_headers = HashMap::new();
    for name in resp.headers_names() {
        if let Some(val) = resp.header(&name) {
            resp_headers.insert(name, val.to_string());
        }
    }

    let mut body = Vec::new();
    resp.into_reader()
        .take(MAX_RESPONSE_BODY)
        .read_to_end(&mut body)
        .map_err(|e| (502u32, format!("failed to read response body: {e}")))?;

    Ok(ProxyResponse {
        status,
        headers: resp_headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (KeyStore, Whitelist) {
        let mut ks = KeyStore::new();
        ks.provision(0, "sk-test-key".into(), "minimax".into());
        let wl = Whitelist::with_defaults();
        (ks, wl)
    }

    fn make_request(key_id: u32, url: &str) -> ProxyRequest {
        ProxyRequest {
            key_id,
            endpoint_url: url.into(),
            method: HttpMethod::Post,
            headers: HashMap::from([("Content-Type".into(), "application/json".into())]),
            body: b"{}".to_vec(),
        }
    }

    fn mock_executor(
        _method: &HttpMethod,
        _url: &str,
        headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> Result<ProxyResponse, (u32, String)> {
        let has_auth = headers.contains_key("Authorization");
        let body = serde_json::json!({
            "mock": true,
            "has_authorization": has_auth,
        });
        Ok(ProxyResponse {
            status: 200,
            headers: HashMap::new(),
            body: body.to_string().into_bytes(),
        })
    }

    #[test]
    fn valid_request_returns_200() {
        let (ks, wl) = setup();
        let req = make_request(0, "https://api.minimax.chat/v1/chat");
        match handle_proxy_with(req, &ks, &wl, mock_executor) {
            ServerMessage::ProxyResponse(r) => {
                assert_eq!(r.status, 200);
                let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                assert_eq!(body["has_authorization"], true);
            }
            other => panic!("expected ProxyResponse, got {:?}", other),
        }
    }

    #[test]
    fn rejected_by_whitelist() {
        let (ks, wl) = setup();
        let req = make_request(0, "https://evil.com/steal");
        match handle_proxy_with(req, &ks, &wl, |_, _, _, _| {
            panic!("executor should not be called")
        }) {
            ServerMessage::Error { code, .. } => assert_eq!(code, 403),
            other => panic!("expected Error, got {:?}", other),
        }
    }

    #[test]
    fn missing_key_slot() {
        let (ks, wl) = setup();
        let req = make_request(99, "https://api.minimax.chat/v1/chat");
        match handle_proxy_with(req, &ks, &wl, |_, _, _, _| {
            panic!("executor should not be called")
        }) {
            ServerMessage::Error { code, .. } => assert_eq!(code, 404),
            other => panic!("expected Error, got {:?}", other),
        }
    }

    #[test]
    fn transport_error_maps_to_502() {
        let (ks, wl) = setup();
        let req = make_request(0, "https://api.minimax.chat/v1/chat");
        match handle_proxy_with(req, &ks, &wl, |_, _, _, _| {
            Err((502, "connection refused".into()))
        }) {
            ServerMessage::Error { code, message } => {
                assert_eq!(code, 502);
                assert!(message.contains("connection refused"));
            }
            other => panic!("expected Error, got {:?}", other),
        }
    }
}
