use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
}

// --- Client → TA messages ---

#[derive(Serialize, Deserialize, Debug)]
pub enum ClientMessage {
    Proxy(ProxyRequest),
    ProvisionKey {
        slot: u32,
        key: String,
        provider: String,
    },
    RemoveKey {
        slot: u32,
    },
    ListSlots,
    AddWhitelistEntry {
        pattern: String,
    },
}

/// Proxy request from the CA.
///
/// The `body` field can be provided as either:
/// - `body`: JSON integer array `[123, 34, ...]` (original format, ~3.6x size)
/// - `body_base64`: base64-encoded string (compact, ~1.33x size)
///
/// If both are present, `body_base64` takes priority.
/// The CA serve mode uses `body_base64` for large payloads to reduce
/// the TEEC transport overhead (220KB → 82KB for a 61KB body).
#[derive(Serialize, Deserialize, Debug)]
pub struct ProxyRequest {
    pub key_id: u32,
    pub endpoint_url: String,
    pub method: HttpMethod,
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
    #[serde(default)]
    pub body_base64: Option<String>,
}

impl ProxyRequest {
    /// Resolve the request body, preferring base64 encoding if available.
    /// Returns the raw body bytes.
    pub fn resolve_body(&self) -> Result<Vec<u8>, String> {
        if let Some(ref b64) = self.body_base64 {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| format!("base64 decode failed: {e}"))
        } else {
            Ok(self.body.clone())
        }
    }
}

// --- TA → Client messages ---

#[derive(Serialize, Deserialize, Debug)]
pub enum ServerMessage {
    ProxyResponse(ProxyResponse),
    Ok {
        message: String,
    },
    Error {
        code: u32,
        message: String,
    },
    SlotList {
        slots: Vec<u32>,
    },
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ProxyResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_client_message() {
        let msg = ClientMessage::ProvisionKey {
            slot: 1,
            key: "sk-test".into(),
            provider: "minimax".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let decoded: ClientMessage = serde_json::from_str(&json).unwrap();
        match decoded {
            ClientMessage::ProvisionKey { slot, key, .. } => {
                assert_eq!(slot, 1);
                assert_eq!(key, "sk-test");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_proxy_request() {
        let req = ProxyRequest {
            key_id: 0,
            endpoint_url: "https://api.minimax.chat/v1/chat".into(),
            method: HttpMethod::Post,
            headers: HashMap::from([("Content-Type".into(), "application/json".into())]),
            body: b"hello".to_vec(),
        };
        let msg = ClientMessage::Proxy(req);
        let json = serde_json::to_string(&msg).unwrap();
        let decoded: ClientMessage = serde_json::from_str(&json).unwrap();
        match decoded {
            ClientMessage::Proxy(r) => {
                assert_eq!(r.key_id, 0);
                assert_eq!(r.body, b"hello");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn roundtrip_server_message() {
        let msg = ServerMessage::ProxyResponse(ProxyResponse {
            status: 200,
            headers: HashMap::new(),
            body: b"ok".to_vec(),
        });
        let json = serde_json::to_string(&msg).unwrap();
        let decoded: ServerMessage = serde_json::from_str(&json).unwrap();
        match decoded {
            ServerMessage::ProxyResponse(r) => assert_eq!(r.status, 200),
            _ => panic!("wrong variant"),
        }
    }
}
