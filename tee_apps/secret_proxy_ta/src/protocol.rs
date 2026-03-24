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

#[derive(Serialize, Deserialize, Debug)]
pub struct ProxyRequest {
    pub key_id: u32,
    pub endpoint_url: String,
    pub method: HttpMethod,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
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
