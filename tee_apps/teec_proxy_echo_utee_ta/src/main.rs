use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};

use bincode::{Decode, Encode, config};
use rust_utee::trace_println;
use serde::{Deserialize, Serialize};

const TA_UUID: &str = "5f92ce9f-30c8-4d0f-8d82-3a4f8a1f9182";
const SOCKET_PATH: &str = "/tmp/5f92ce9f-30c8-4d0f-8d82-3a4f8a1f9182.sock";
const CMD_PROXY_REQUEST: u32 = 0x0000_0001;

const TEE_SUCCESS: u32 = 0x0000_0000;
const TEE_ERROR_NOT_SUPPORTED: u32 = 0xFFFF000A;
const BIZ_SUCCESS: u32 = 0x900D;
const BIZ_ERR_BAD_JSON: u32 = 0xE001;
const BIZ_ERR_EMPTY_BODY: u32 = 0xE002;
const BIZ_ERR_EMPTY_ENDPOINT: u32 = 0xE003;

#[derive(Debug, Deserialize)]
enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
}

#[derive(Debug, Deserialize)]
struct ProxyRequest {
    key_id: u32,
    endpoint_url: String,
    method: HttpMethod,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

/// 回传给 CA 的响应体（JSON 置于 `param2`）；不含 `request_id`。
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ProxyResponse {
    status_code: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

/// 固定演示数据，供端到端验证 `param2` 通路。
fn demo_proxy_response() -> ProxyResponse {
    ProxyResponse {
        status_code: 200,
        headers: HashMap::from([
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Demo-TA".to_string(), "teec_proxy_echo_utee_ta".to_string()),
        ]),
        body: br#"{"ok":true,"message":"demo-from-ta"}"#.to_vec(),
    }
}

/// 预留：真实业务（密钥、HTTPS、上游请求等）在此实现；当前返回演示响应。
fn handle_proxy_request(_req: &ProxyRequest) -> ProxyResponse {
    demo_proxy_response()
}

/// 编排入口：解析后的 `ProxyRequest` → `ProxyResponse`。
fn process_proxy_request(req: ProxyRequest) -> ProxyResponse {
    handle_proxy_request(&req)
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
    RequestCancellation {
        session_id: u32,
    },
    Panic {
        panic_code: u32,
    },
}

#[derive(Encode, Decode)]
enum TeeResponse {
    OpenSession { session_id: u32, result: u32 },
    CloseSession { result: u32 },
    InvokeCommand { params: Parameters, result: u32 },
    RequestCancellation { result: u32 },
}

#[derive(Encode, Decode, Clone)]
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

#[derive(Encode, Decode, Clone)]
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

#[derive(Encode, Decode, Clone)]
struct TeeParam {
    data: Vec<u8>,
    value: Value,
}

#[derive(Encode, Decode, Clone, Copy)]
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

fn main() {
    let _ = std::fs::remove_file(SOCKET_PATH);
    let listener = UnixListener::bind(SOCKET_PATH).unwrap_or_else(|e| {
        eprintln!("teec_proxy_echo_utee_ta: bind {} 失败: {e}", SOCKET_PATH);
        std::process::exit(1);
    });

    println!("teec_proxy_echo_utee_ta: UUID={TA_UUID}");
    println!("teec_proxy_echo_utee_ta: listening on {SOCKET_PATH}");
    trace_println!("teec_proxy_echo_utee_ta trace enabled");

    for stream in listener.incoming() {
        match stream {
            Ok(mut conn) => {
                if let Err(e) = handle_connection(&mut conn) {
                    eprintln!("teec_proxy_echo_utee_ta: connection error: {e}");
                }
            }
            Err(e) => eprintln!("teec_proxy_echo_utee_ta: accept error: {e}"),
        }
    }
}

fn handle_connection(conn: &mut UnixStream) -> std::io::Result<()> {
    let req = read_request(conn)?;
    let resp = dispatch(req);
    let out = bincode::encode_to_vec(resp, config::standard())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    conn.write_all(&out)?;
    conn.flush()?;
    Ok(())
}

fn read_request(conn: &mut UnixStream) -> std::io::Result<TeeRequest> {
    let mut len_buf = [0u8; 4];
    conn.read_exact(&mut len_buf)?;
    let len = u32::from_ne_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    conn.read_exact(&mut payload)?;
    bincode::decode_from_slice::<TeeRequest, _>(&payload, config::standard())
        .map(|(msg, _)| msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

fn dispatch(req: TeeRequest) -> TeeResponse {
    match req {
        TeeRequest::OpenSession { uuid, .. } => {
            println!("teec_proxy_echo_utee_ta: OpenSession uuid={uuid}");
            TeeResponse::OpenSession {
                session_id: 1,
                result: TEE_SUCCESS,
            }
        }
        TeeRequest::CloseSession { session_id } => {
            println!("teec_proxy_echo_utee_ta: CloseSession session_id={session_id}");
            TeeResponse::CloseSession {
                result: TEE_SUCCESS,
            }
        }
        TeeRequest::RequestCancellation { session_id } => {
            println!("teec_proxy_echo_utee_ta: RequestCancellation session_id={session_id}");
            TeeResponse::RequestCancellation {
                result: TEE_SUCCESS,
            }
        }
        TeeRequest::InvokeCommand { cmd_id, params, .. } => {
            if cmd_id != CMD_PROXY_REQUEST {
                return TeeResponse::InvokeCommand {
                    params: Parameters::default(),
                    result: TEE_ERROR_NOT_SUPPORTED,
                };
            }

            let payload = params.0.raw.data;
            let parsed: Result<ProxyRequest, _> = serde_json::from_slice(&payload);
            match parsed {
                Ok(req) => {
                    let biz_code = if req.endpoint_url.trim().is_empty() {
                        BIZ_ERR_EMPTY_ENDPOINT
                    } else if req.body.is_empty() {
                        BIZ_ERR_EMPTY_BODY
                    } else {
                        BIZ_SUCCESS
                    };

                    println!("=== teec_proxy_echo_utee_ta: 收到 ProxyRequest ===");
                    println!("key_id: {}", req.key_id);
                    println!("endpoint_url: {}", req.endpoint_url);
                    println!("method: {:?}", req.method);
                    println!("headers_count: {}", req.headers.len());
                    println!("body_len: {}", req.body.len());

                    let mut out = Parameters::default();
                    if biz_code == BIZ_SUCCESS {
                        let proxy_resp = process_proxy_request(req);
                        let status = proxy_resp.status_code;
                        let json = serde_json::to_vec(&proxy_resp).unwrap_or_default();
                        out.1.param_type = ParamType::ValueOutput;
                        out.1.raw.value = Value {
                            a: biz_code,
                            b: u32::from(status),
                        };
                        out.2.param_type = ParamType::MemrefOutput;
                        out.2.raw.data = json;
                    } else {
                        out.1.param_type = ParamType::ValueOutput;
                        out.1.raw.value = Value {
                            a: biz_code,
                            b: 0,
                        };
                    }
                    TeeResponse::InvokeCommand {
                        params: out,
                        result: TEE_SUCCESS,
                    }
                }
                Err(e) => {
                    eprintln!("teec_proxy_echo_utee_ta: ProxyRequest JSON 解析失败: {e}");
                    let mut out = Parameters::default();
                    out.1.param_type = ParamType::ValueOutput;
                    out.1.raw.value = Value {
                        a: BIZ_ERR_BAD_JSON,
                        b: 0,
                    };
                    TeeResponse::InvokeCommand {
                        params: out,
                        result: TEE_SUCCESS,
                    }
                }
            }
        }
        TeeRequest::Panic { panic_code } => {
            eprintln!("teec_proxy_echo_utee_ta: got panic request, code={panic_code}");
            TeeResponse::CloseSession {
                result: TEE_ERROR_NOT_SUPPORTED,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    #[derive(Serialize)]
    struct TestProxyRequest {
        key_id: u32,
        endpoint_url: String,
        method: &'static str,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    fn invoke_with_payload(payload: Vec<u8>) -> TeeResponse {
        let mut params = Parameters::default();
        params.0.param_type = ParamType::MemrefInput;
        params.0.raw.data = payload;
        params.1.param_type = ParamType::ValueOutput;
        params.2.param_type = ParamType::MemrefOutput;
        dispatch(TeeRequest::InvokeCommand {
            session_id: 1,
            cmd_id: CMD_PROXY_REQUEST,
            params,
        })
    }

    #[test]
    fn unit_success_path() {
        let req = TestProxyRequest {
            key_id: 7,
            endpoint_url: "https://api.example.com/v1/chat/completions".to_string(),
            method: "Post",
            headers: HashMap::new(),
            body: b"{}".to_vec(),
        };
        let payload = serde_json::to_vec(&req).unwrap();
        let expected = demo_proxy_response();
        match invoke_with_payload(payload) {
            TeeResponse::InvokeCommand { params, result } => {
                assert_eq!(result, TEE_SUCCESS);
                assert_eq!(params.1.raw.value.a, BIZ_SUCCESS);
                assert_eq!(params.1.raw.value.b, u32::from(expected.status_code));
                assert_eq!(params.2.param_type, ParamType::MemrefOutput);
                let got: ProxyResponse =
                    serde_json::from_slice(&params.2.raw.data).expect("param2 JSON");
                assert_eq!(got, expected);
            }
            _ => panic!("unexpected response"),
        }
    }

    #[test]
    fn unit_bad_json() {
        match invoke_with_payload(b"{bad-json".to_vec()) {
            TeeResponse::InvokeCommand { params, result } => {
                assert_eq!(result, TEE_SUCCESS);
                assert_eq!(params.1.raw.value.a, BIZ_ERR_BAD_JSON);
                assert!(params.2.raw.data.is_empty());
            }
            _ => panic!("unexpected response"),
        }
    }

    #[test]
    fn unit_empty_body() {
        let req = TestProxyRequest {
            key_id: 7,
            endpoint_url: "https://api.example.com/v1/chat/completions".to_string(),
            method: "Post",
            headers: HashMap::new(),
            body: vec![],
        };
        let payload = serde_json::to_vec(&req).unwrap();
        match invoke_with_payload(payload) {
            TeeResponse::InvokeCommand { params, result } => {
                assert_eq!(result, TEE_SUCCESS);
                assert_eq!(params.1.raw.value.a, BIZ_ERR_EMPTY_BODY);
                assert!(params.2.raw.data.is_empty());
            }
            _ => panic!("unexpected response"),
        }
    }

    #[test]
    fn unit_empty_endpoint() {
        let req = TestProxyRequest {
            key_id: 7,
            endpoint_url: " ".to_string(),
            method: "Post",
            headers: HashMap::new(),
            body: b"{}".to_vec(),
        };
        let payload = serde_json::to_vec(&req).unwrap();
        match invoke_with_payload(payload) {
            TeeResponse::InvokeCommand { params, result } => {
                assert_eq!(result, TEE_SUCCESS);
                assert_eq!(params.1.raw.value.a, BIZ_ERR_EMPTY_ENDPOINT);
                assert!(params.2.raw.data.is_empty());
            }
            _ => panic!("unexpected response"),
        }
    }

    #[test]
    fn unit_unsupported_cmd() {
        let params = Parameters::default();
        match dispatch(TeeRequest::InvokeCommand {
            session_id: 1,
            cmd_id: 9999,
            params,
        }) {
            TeeResponse::InvokeCommand { result, .. } => assert_eq!(result, TEE_ERROR_NOT_SUPPORTED),
            _ => panic!("unexpected response"),
        }
    }
}
