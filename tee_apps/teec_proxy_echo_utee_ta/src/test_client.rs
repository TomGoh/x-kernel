use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

use bincode::{Decode, Encode, config};
use serde::{Deserialize, Serialize};

const SOCKET_PATH: &str = "/tmp/5f92ce9f-30c8-4d0f-8d82-3a4f8a1f9182.sock";
const CMD_PROXY_REQUEST: u32 = 0x0000_0001;

const TEE_SUCCESS: u32 = 0x0000_0000;
const BIZ_SUCCESS: u32 = 0x900D;
const BIZ_ERR_BAD_JSON: u32 = 0xE001;
const BIZ_ERR_EMPTY_BODY: u32 = 0xE002;
const BIZ_ERR_EMPTY_ENDPOINT: u32 = 0xE003;

#[derive(Serialize)]
enum HttpMethod {
    Post,
}

#[derive(Serialize)]
struct ProxyRequest {
    key_id: u32,
    endpoint_url: String,
    method: HttpMethod,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct ProxyResponse {
    status_code: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Encode, Decode)]
enum TeeRequest {
    OpenSession {
        uuid: String,
        connection_method: u32,
        params: Parameters,
    },
    CloseSession {
        session_id: u32,
    },
    InvokeCommand {
        session_id: u32,
        cmd_id: u32,
        params: Parameters,
    },
}

#[derive(Encode, Decode, Debug)]
enum TeeResponse {
    OpenSession { session_id: u32, result: u32 },
    CloseSession { result: u32 },
    InvokeCommand { params: Parameters, result: u32 },
    RequestCancellation { result: u32 },
}

#[derive(Encode, Decode, Clone, Debug)]
struct Parameters(Parameter, Parameter, Parameter, Parameter);

impl Parameters {
    fn default() -> Self {
        Self(
            Parameter::default(),
            Parameter::default(),
            Parameter::default(),
            Parameter::default(),
        )
    }
}

#[derive(Encode, Decode, Clone, Debug)]
struct Parameter {
    raw: TeeParam,
    param_type: ParamType,
}

impl Parameter {
    fn default() -> Self {
        Self {
            raw: TeeParam {
                data: Vec::new(),
                value: Value { a: 0, b: 0 },
            },
            param_type: ParamType::None,
        }
    }
}

#[derive(Encode, Decode, Clone, Debug)]
struct TeeParam {
    data: Vec<u8>,
    value: Value,
}

#[derive(Encode, Decode, Clone, Copy, Debug)]
struct Value {
    a: u32,
    b: u32,
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq)]
enum ParamType {
    None = 0,
    ValueInput = 1,
    ValueOutput = 2,
    ValueInout = 3,
    MemrefInput = 5,
    MemrefOutput = 6,
    MemrefInout = 7,
}

fn send_req(conn: &mut UnixStream, req: TeeRequest) -> TeeResponse {
    let payload = bincode::encode_to_vec(req, config::standard()).unwrap();
    conn.write_all(&(payload.len() as u32).to_ne_bytes()).unwrap();
    conn.write_all(&payload).unwrap();
    conn.flush().unwrap();

    let mut buf = vec![0u8; 8192];
    let n = conn.read(&mut buf).unwrap();
    let (resp, _) = bincode::decode_from_slice::<TeeResponse, _>(&buf[..n], config::standard()).unwrap();
    resp
}

fn send_req_once(req: TeeRequest) -> TeeResponse {
    let mut conn = connect_with_retry(SOCKET_PATH, 50, Duration::from_millis(100))
        .unwrap_or_else(|e| {
            eprintln!("cannot connect {}: {e}", SOCKET_PATH);
            std::process::exit(1);
        });
    send_req(&mut conn, req)
}

fn invoke_with_payload(session_id: u32, payload: Vec<u8>) -> TeeResponse {
    let mut params = Parameters::default();
    params.0.param_type = ParamType::MemrefInput;
    params.0.raw.data = payload;
    params.1.param_type = ParamType::ValueOutput;
    params.2.param_type = ParamType::MemrefOutput;

    send_req_once(
        TeeRequest::InvokeCommand {
            session_id,
            cmd_id: CMD_PROXY_REQUEST,
            params,
        },
    )
}

fn main() {
    let open = send_req_once(
        TeeRequest::OpenSession {
            uuid: "5f92ce9f-30c8-4d0f-8d82-3a4f8a1f9182".to_string(),
            connection_method: 0,
            params: Parameters::default(),
        },
    );
    let session_id = match open {
        TeeResponse::OpenSession { session_id, result } => {
            assert_eq!(result, TEE_SUCCESS, "open session failed");
            session_id
        }
        other => panic!("unexpected open response: {:?}", other),
    };

    // Case 1: success path
    let success_req = ProxyRequest {
        key_id: 7,
        endpoint_url: "https://api.example.com/v1/chat/completions".to_string(),
        method: HttpMethod::Post,
        headers: HashMap::from([("Content-Type".to_string(), "application/json".to_string())]),
        body: b"{\"ok\":true}".to_vec(),
    };
    let success_payload = serde_json::to_vec(&success_req).unwrap();
    match invoke_with_payload(session_id, success_payload) {
        TeeResponse::InvokeCommand { params, result } => {
            assert_eq!(result, TEE_SUCCESS);
            assert_eq!(params.1.raw.value.a, BIZ_SUCCESS);
            assert_eq!(params.1.raw.value.b, 200);
            assert_eq!(params.2.param_type, ParamType::MemrefOutput);
            let pr: ProxyResponse = serde_json::from_slice(&params.2.raw.data).unwrap();
            assert_eq!(pr.status_code, 200);
            assert_eq!(
                pr.body.as_slice(),
                br#"{"ok":true,"message":"demo-from-ta"}"#.as_slice()
            );
        }
        other => panic!("unexpected invoke success response: {:?}", other),
    }

    // Case 2: bad json
    match invoke_with_payload(session_id, b"{bad-json".to_vec()) {
        TeeResponse::InvokeCommand { params, result } => {
            assert_eq!(result, TEE_SUCCESS);
            assert_eq!(params.1.raw.value.a, BIZ_ERR_BAD_JSON);
            assert!(params.2.raw.data.is_empty());
        }
        other => panic!("unexpected bad json response: {:?}", other),
    }

    // Case 3: empty body
    let empty_body_req = ProxyRequest {
        key_id: 7,
        endpoint_url: "https://api.example.com/v1/chat/completions".to_string(),
        method: HttpMethod::Post,
        headers: HashMap::new(),
        body: vec![],
    };
    let empty_body_payload = serde_json::to_vec(&empty_body_req).unwrap();
    match invoke_with_payload(session_id, empty_body_payload) {
        TeeResponse::InvokeCommand { params, result } => {
            assert_eq!(result, TEE_SUCCESS);
            assert_eq!(params.1.raw.value.a, BIZ_ERR_EMPTY_BODY);
            assert!(params.2.raw.data.is_empty());
        }
        other => panic!("unexpected empty body response: {:?}", other),
    }

    // Case 4: empty endpoint
    let empty_endpoint_req = ProxyRequest {
        key_id: 7,
        endpoint_url: "   ".to_string(),
        method: HttpMethod::Post,
        headers: HashMap::new(),
        body: b"{}".to_vec(),
    };
    let empty_endpoint_payload = serde_json::to_vec(&empty_endpoint_req).unwrap();
    match invoke_with_payload(session_id, empty_endpoint_payload) {
        TeeResponse::InvokeCommand { params, result } => {
            assert_eq!(result, TEE_SUCCESS);
            assert_eq!(params.1.raw.value.a, BIZ_ERR_EMPTY_ENDPOINT);
            assert!(params.2.raw.data.is_empty());
        }
        other => panic!("unexpected empty endpoint response: {:?}", other),
    }

    match send_req_once(TeeRequest::CloseSession { session_id }) {
        TeeResponse::CloseSession { result } => assert_eq!(result, TEE_SUCCESS),
        other => panic!("unexpected close response: {:?}", other),
    }

    println!("teec_proxy_echo_utee_ta_test_client: all tests passed");
}

fn connect_with_retry(path: &str, retries: usize, interval: Duration) -> std::io::Result<UnixStream> {
    let mut last_err = None;
    for _ in 0..retries {
        match UnixStream::connect(path) {
            Ok(s) => return Ok(s),
            Err(e) => {
                last_err = Some(e);
                thread::sleep(interval);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("unknown connect error")))
}
