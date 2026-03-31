mod framing;
mod http_builder;
mod http_parser;
mod key_store;
mod protocol;
mod proxy;
#[cfg(not(any(feature = "direct-http", feature = "vsock-forwarder")))]
mod relay;
#[cfg(feature = "vsock-forwarder")]
mod tls_diag;
#[cfg(feature = "vsock-forwarder")]
mod tls_proxy;
#[cfg(feature = "vsock-forwarder")]
mod vsock;
mod whitelist;
#[allow(dead_code)]
mod tee_persistence;

use key_store::KeyStore;
use whitelist::Whitelist;

use bincode::{Decode, Encode, config};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};

// ---------------------------------------------------------------------------
// TA identity
// ---------------------------------------------------------------------------

const TA_UUID: &str = "a3f79c15-72d0-4e3a-b8d1-9f2ca3e81054";
const SOCKET_PATH: &str = "/tmp/a3f79c15-72d0-4e3a-b8d1-9f2ca3e81054.sock";

// ---------------------------------------------------------------------------
// GP TEE command IDs (CA uses TEEC_InvokeCommand with these)
// ---------------------------------------------------------------------------

const CMD_PROXY_REQUEST:   u32 = 0x0001;
const CMD_PROVISION_KEY:   u32 = 0x0002;
const CMD_REMOVE_KEY:      u32 = 0x0003;
const CMD_LIST_SLOTS:      u32 = 0x0004;
const CMD_ADD_WHITELIST:   u32 = 0x0005;
const CMD_RELAY_DATA:      u32 = 0x0006;

// ---------------------------------------------------------------------------
// TEE result / business codes
// ---------------------------------------------------------------------------

const TEE_SUCCESS:             u32 = 0x0000_0000;
const TEE_ERROR_NOT_SUPPORTED: u32 = 0xFFFF_000A;

const BIZ_SUCCESS:          u32 = 0x900D;
const BIZ_RELAY_START:      u32 = 0x9001;
const BIZ_RELAY_CONTINUE:   u32 = 0x9002;
const BIZ_RELAY_DONE:       u32 = 0x9003;
const BIZ_RELAY_STREAMING:  u32 = 0x9004;
const BIZ_ERR_BAD_JSON:     u32 = 0xE001;
const BIZ_ERR_KEY_NOT_FOUND: u32 = 0xE004;
const BIZ_ERR_FORBIDDEN:    u32 = 0xE005;
const BIZ_ERR_TRANSPORT:    u32 = 0xE006;
const BIZ_ERR_UNKNOWN:      u32 = 0xEEEE;

// ---------------------------------------------------------------------------
// GP TEE wire types (bincode — mirrors teec_proxy_echo_utee_ta pattern)
// ---------------------------------------------------------------------------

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
            raw: TeeParam { data: Vec::new(), value: Value { a: 0, b: 0 } },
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
    None       = 0,
    ValueInput = 1,
    ValueOutput = 2,
    ValueInout  = 3,
    MemrefInput  = 5,
    MemrefOutput = 6,
    MemrefInout  = 7,
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

fn main() {
    println!("SecretProxyTA: starting (GP TEE mode)");
    println!("SecretProxyTA: UUID={TA_UUID}");

    // Persistence backend selection (unchanged from prototype)
    #[cfg(feature = "direct-http")]
    let key_persistence: Box<dyn key_store::Persistence> = {
        Box::new(key_store::FilePersistence::from_env_or_default())
    };
    #[cfg(all(feature = "tee", not(feature = "direct-http")))]
    let key_persistence: Box<dyn key_store::Persistence> = {
        println!("SecretProxyTA: using TEE Trusted Storage for key persistence");
        Box::new(tee_persistence::TeePersistence::new())
    };
    #[cfg(not(any(feature = "tee", feature = "direct-http")))]
    let key_persistence: Box<dyn key_store::Persistence> = {
        Box::new(key_store::FilePersistence::from_env_or_default())
    };
    let mut key_store = KeyStore::with_persistence(key_persistence);

    load_tee_keys(&mut key_store);

    let wl_persistence = Box::new(whitelist::FileWhitelistPersistence::from_env_or_default());
    let mut whitelist = Whitelist::with_persistence(wl_persistence);

    // Active relay session (spans multiple TEEC InvokeCommand calls)
    #[cfg(not(any(feature = "direct-http", feature = "vsock-forwarder")))]
    let mut active_relay: Option<relay::RelaySession> = None;

    // Bind Unix socket for teec_cc_bridge → TA communication
    let _ = std::fs::remove_file(SOCKET_PATH);
    let listener = UnixListener::bind(SOCKET_PATH).unwrap_or_else(|e| {
        eprintln!("SecretProxyTA: bind {} failed: {e}", SOCKET_PATH);
        std::process::exit(1);
    });
    println!("SecretProxyTA: listening on {SOCKET_PATH}");

    for stream in listener.incoming() {
        match stream {
            Ok(mut conn) => {
                #[cfg(not(any(feature = "direct-http", feature = "vsock-forwarder")))]
                let result = handle_connection(&mut conn, &mut key_store, &mut whitelist, &mut active_relay);
                #[cfg(any(feature = "direct-http", feature = "vsock-forwarder"))]
                let result = handle_connection(&mut conn, &mut key_store, &mut whitelist);

                if let Err(e) = result {
                    eprintln!("SecretProxyTA: connection error: {e}");
                }
            }
            Err(e) => eprintln!("SecretProxyTA: accept error: {e}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Connection handler: read bincode TeeRequest, dispatch, write TeeResponse
// ---------------------------------------------------------------------------

#[cfg(not(any(feature = "direct-http", feature = "vsock-forwarder")))]
fn handle_connection(
    conn: &mut UnixStream,
    key_store: &mut KeyStore,
    whitelist: &mut Whitelist,
    active_relay: &mut Option<relay::RelaySession>,
) -> std::io::Result<()> {
    let req = read_request(conn)?;
    let resp = dispatch(req, key_store, whitelist, active_relay);
    let out = bincode::encode_to_vec(resp, config::standard())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    conn.write_all(&out)?;
    conn.flush()?;
    Ok(())
}

#[cfg(any(feature = "direct-http", feature = "vsock-forwarder"))]
fn handle_connection(
    conn: &mut UnixStream,
    key_store: &mut KeyStore,
    whitelist: &mut Whitelist,
) -> std::io::Result<()> {
    let req = read_request(conn)?;
    let resp = dispatch(req, key_store, whitelist);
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

// ---------------------------------------------------------------------------
// GP TEE command dispatch
// ---------------------------------------------------------------------------

#[cfg(not(any(feature = "direct-http", feature = "vsock-forwarder")))]
fn dispatch(
    req: TeeRequest,
    key_store: &mut KeyStore,
    whitelist: &mut Whitelist,
    active_relay: &mut Option<relay::RelaySession>,
) -> TeeResponse {
    match req {
        TeeRequest::OpenSession { uuid, .. } => {
            println!("SecretProxyTA: OpenSession uuid={uuid}");
            TeeResponse::OpenSession { session_id: 1, result: TEE_SUCCESS }
        }

        TeeRequest::CloseSession { session_id } => {
            println!("SecretProxyTA: CloseSession session_id={session_id}");
            *active_relay = None; // clean up any abandoned relay
            TeeResponse::CloseSession { result: TEE_SUCCESS }
        }

        TeeRequest::RequestCancellation { session_id } => {
            println!("SecretProxyTA: RequestCancellation session_id={session_id}");
            TeeResponse::RequestCancellation { result: TEE_SUCCESS }
        }

        TeeRequest::Panic { panic_code } => {
            eprintln!("SecretProxyTA: Panic request code={panic_code}");
            TeeResponse::CloseSession { result: TEE_ERROR_NOT_SUPPORTED }
        }

        TeeRequest::InvokeCommand { cmd_id, params, .. } => {
            println!("SecretProxyTA: InvokeCommand cmd_id=0x{cmd_id:04x}");
            match cmd_id {
                CMD_PROXY_REQUEST  => invoke_proxy_relay(params, key_store, whitelist, active_relay),
                CMD_RELAY_DATA     => invoke_relay_data(params, active_relay),
                CMD_PROVISION_KEY  => invoke_provision_key(params, key_store),
                CMD_REMOVE_KEY     => invoke_remove_key(params, key_store),
                CMD_LIST_SLOTS     => invoke_list_slots(key_store),
                CMD_ADD_WHITELIST  => invoke_add_whitelist(params, whitelist),
                _ => TeeResponse::InvokeCommand {
                    params: Parameters::default(),
                    result: TEE_ERROR_NOT_SUPPORTED,
                },
            }
        }
    }
}

#[cfg(any(feature = "direct-http", feature = "vsock-forwarder"))]
fn dispatch(
    req: TeeRequest,
    key_store: &mut KeyStore,
    whitelist: &mut Whitelist,
) -> TeeResponse {
    match req {
        TeeRequest::OpenSession { uuid, .. } => {
            println!("SecretProxyTA: OpenSession uuid={uuid}");
            TeeResponse::OpenSession { session_id: 1, result: TEE_SUCCESS }
        }

        TeeRequest::CloseSession { session_id } => {
            println!("SecretProxyTA: CloseSession session_id={session_id}");
            TeeResponse::CloseSession { result: TEE_SUCCESS }
        }

        TeeRequest::RequestCancellation { session_id } => {
            println!("SecretProxyTA: RequestCancellation session_id={session_id}");
            TeeResponse::RequestCancellation { result: TEE_SUCCESS }
        }

        TeeRequest::Panic { panic_code } => {
            eprintln!("SecretProxyTA: Panic request code={panic_code}");
            TeeResponse::CloseSession { result: TEE_ERROR_NOT_SUPPORTED }
        }

        TeeRequest::InvokeCommand { cmd_id, params, .. } => {
            println!("SecretProxyTA: InvokeCommand cmd_id=0x{cmd_id:04x}");
            match cmd_id {
                CMD_PROXY_REQUEST  => invoke_proxy(params, key_store, whitelist),
                CMD_PROVISION_KEY  => invoke_provision_key(params, key_store),
                CMD_REMOVE_KEY     => invoke_remove_key(params, key_store),
                CMD_LIST_SLOTS     => invoke_list_slots(key_store),
                CMD_ADD_WHITELIST  => invoke_add_whitelist(params, whitelist),
                _ => TeeResponse::InvokeCommand {
                    params: Parameters::default(),
                    result: TEE_ERROR_NOT_SUPPORTED,
                },
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CMD_PROXY_REQUEST (0x0001) — relay mode (default)
//   Initiates a TLS relay session.  Returns the target host:port and initial
//   TLS bytes (ClientHello) for the CA to send.  The CA then enters a relay
//   loop using CMD_RELAY_DATA.
//
//   params[0] MemrefInput  — JSON ProxyRequest (CA → TA)
//   params[1] ValueOutput  — {a: BIZ_RELAY_START, b: 0} or error biz code
//   params[2] MemrefOutput — target "host:port" (on RELAY_START)
//   params[3] MemrefOutput — initial TLS bytes (on RELAY_START)
// ---------------------------------------------------------------------------

#[cfg(not(any(feature = "direct-http", feature = "vsock-forwarder")))]
fn invoke_proxy_relay(
    params: Parameters,
    key_store: &mut KeyStore,
    whitelist: &mut Whitelist,
    active_relay: &mut Option<relay::RelaySession>,
) -> TeeResponse {
    use protocol::ProxyRequest;

    let payload = &params.0.raw.data;
    let req: ProxyRequest = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("SecretProxyTA: CMD_PROXY_REQUEST bad JSON: {e}");
            return make_value_response(BIZ_ERR_BAD_JSON, 0);
        }
    };

    println!("SecretProxyTA: Proxy (relay) → {}", req.endpoint_url);

    // Validate and prepare (whitelist check, key injection)
    let prepared = match proxy::prepare_proxy_request(req, key_store, whitelist) {
        Ok(p) => p,
        Err(protocol::ServerMessage::Error { code, .. }) => {
            let biz = match code {
                403 => BIZ_ERR_FORBIDDEN,
                404 => BIZ_ERR_KEY_NOT_FOUND,
                _ => BIZ_ERR_UNKNOWN,
            };
            return make_value_response(biz, code);
        }
        Err(_) => return make_value_response(BIZ_ERR_UNKNOWN, 0),
    };

    // Create relay session (TLS ClientHello)
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        relay::RelaySession::new(
            &prepared.method,
            &prepared.url,
            &prepared.headers,
            &prepared.body,
        )
    }));

    match result {
        Ok(Ok((session, target, initial_tls))) => {
            *active_relay = Some(session);

            // params[0] is occupied by MemrefInput (request JSON)
            // Use params[2] for target and params[3] for TLS bytes
            let mut out = Parameters::default();
            out.1.param_type = ParamType::ValueOutput;
            out.1.raw.value = Value { a: BIZ_RELAY_START, b: 0 };
            out.2.param_type = ParamType::MemrefOutput;
            out.2.raw.data = target.into_bytes();
            out.3.param_type = ParamType::MemrefOutput;
            out.3.raw.data = initial_tls;
            TeeResponse::InvokeCommand { params: out, result: TEE_SUCCESS }
        }
        Ok(Err((code, msg))) => {
            eprintln!("SecretProxyTA: relay session init failed: {msg}");
            make_value_response(BIZ_ERR_TRANSPORT, code)
        }
        Err(panic_info) => {
            eprintln!("SecretProxyTA: {}", format_panic_message(&panic_info));
            make_value_response(BIZ_ERR_TRANSPORT, 502)
        }
    }
}

// ---------------------------------------------------------------------------
// CMD_RELAY_DATA (0x0006)
//   params[0] MemrefInput  — bytes received from TCP server (empty = EOF)
//   params[1] ValueOutput  — {a: BIZ_RELAY_CONTINUE|DONE|ERR, b: http_status}
//   params[2] MemrefOutput — TLS bytes to send (CONTINUE) or ProxyResponse JSON (DONE)
// ---------------------------------------------------------------------------

#[cfg(not(any(feature = "direct-http", feature = "vsock-forwarder")))]
fn invoke_relay_data(
    params: Parameters,
    active_relay: &mut Option<relay::RelaySession>,
) -> TeeResponse {
    let session = match active_relay.as_mut() {
        Some(s) => s,
        None => {
            eprintln!("SecretProxyTA: CMD_RELAY_DATA with no active relay session");
            return make_value_response(BIZ_ERR_TRANSPORT, 0);
        }
    };

    let server_data = &params.0.raw.data;

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session.process_relay(server_data)
    }));

    match result {
        Ok(relay::RelayResult::Continue { tls_bytes_to_send }) => {
            let mut out = Parameters::default();
            out.1.param_type = ParamType::ValueOutput;
            out.1.raw.value = Value { a: BIZ_RELAY_CONTINUE, b: 0 };
            out.2.param_type = ParamType::MemrefOutput;
            out.2.raw.data = tls_bytes_to_send;
            TeeResponse::InvokeCommand { params: out, result: TEE_SUCCESS }
        }
        Ok(relay::RelayResult::Streaming { plaintext, tls_bytes_to_send }) => {
            let mut out = Parameters::default();
            out.1.param_type = ParamType::ValueOutput;
            out.1.raw.value = Value { a: BIZ_RELAY_STREAMING, b: 0 };
            out.2.param_type = ParamType::MemrefOutput;
            out.2.raw.data = plaintext;
            out.3.param_type = ParamType::MemrefOutput;
            out.3.raw.data = tls_bytes_to_send;
            TeeResponse::InvokeCommand { params: out, result: TEE_SUCCESS }
        }
        Ok(relay::RelayResult::Done { response, tls_bytes_to_send }) => {
            let status = response.status;
            let json = serde_json::to_vec(&response).unwrap_or_default();
            *active_relay = None; // session complete

            let mut out = Parameters::default();
            out.1.param_type = ParamType::ValueOutput;
            out.1.raw.value = Value { a: BIZ_RELAY_DONE, b: u32::from(status) };
            out.2.param_type = ParamType::MemrefOutput;
            out.2.raw.data = json;
            // params[3]: any final TLS bytes (e.g. close_notify) the CA should send
            out.3.param_type = ParamType::MemrefOutput;
            out.3.raw.data = tls_bytes_to_send;
            TeeResponse::InvokeCommand { params: out, result: TEE_SUCCESS }
        }
        Ok(relay::RelayResult::Error { code, message }) => {
            eprintln!("SecretProxyTA: relay error: {message}");
            *active_relay = None;
            make_value_response(BIZ_ERR_TRANSPORT, code)
        }
        Err(panic_info) => {
            eprintln!("SecretProxyTA: {}", format_panic_message(&panic_info));
            *active_relay = None;
            make_value_response(BIZ_ERR_TRANSPORT, 502)
        }
    }
}

// ---------------------------------------------------------------------------
// CMD_PROXY_REQUEST (0x0001) — legacy vsock-forwarder / direct-http mode
//   params[0] MemrefInput  — JSON ProxyRequest
//   params[1] ValueOutput  — {a: biz_code, b: http_status_or_error_code}
//   params[2] MemrefOutput — JSON ProxyResponse (only on BIZ_SUCCESS)
// ---------------------------------------------------------------------------

#[cfg(any(feature = "direct-http", feature = "vsock-forwarder"))]
fn invoke_proxy(
    params: Parameters,
    key_store: &mut KeyStore,
    whitelist: &mut Whitelist,
) -> TeeResponse {
    use protocol::ProxyRequest;

    let payload = &params.0.raw.data;
    let req: ProxyRequest = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("SecretProxyTA: CMD_PROXY_REQUEST bad JSON: {e}");
            return make_value_response(BIZ_ERR_BAD_JSON, 0);
        }
    };

    println!("SecretProxyTA: Proxy → {}", req.endpoint_url);

    match proxy::handle_proxy(req, key_store, whitelist) {
        protocol::ServerMessage::ProxyResponse(resp) => {
            let status = resp.status;
            let json = serde_json::to_vec(&resp).unwrap_or_default();
            let mut out = Parameters::default();
            out.1.param_type = ParamType::ValueOutput;
            out.1.raw.value = Value { a: BIZ_SUCCESS, b: u32::from(status) };
            out.2.param_type = ParamType::MemrefOutput;
            out.2.raw.data = json;
            TeeResponse::InvokeCommand { params: out, result: TEE_SUCCESS }
        }
        protocol::ServerMessage::Error { code, message } => {
            eprintln!("SecretProxyTA: proxy error code={code}: {message}");
            let biz = match code {
                403 => BIZ_ERR_FORBIDDEN,
                404 => BIZ_ERR_KEY_NOT_FOUND,
                502 => BIZ_ERR_TRANSPORT,
                _   => BIZ_ERR_UNKNOWN,
            };
            make_value_response(biz, code)
        }
        _ => make_value_response(BIZ_ERR_UNKNOWN, 0),
    }
}

// ---------------------------------------------------------------------------
// CMD_PROVISION_KEY (0x0002)
//   params[0] MemrefInput  — JSON {slot: u32, key: String, provider: String}
//   params[1] ValueOutput  — {a: biz_code, b: 0}
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct ProvisionKeyRequest {
    slot: u32,
    key: String,
    provider: String,
}

fn invoke_provision_key(params: Parameters, key_store: &mut KeyStore) -> TeeResponse {
    let payload = &params.0.raw.data;
    let req: ProvisionKeyRequest = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("SecretProxyTA: CMD_PROVISION_KEY bad JSON: {e}");
            return make_value_response(BIZ_ERR_BAD_JSON, 0);
        }
    };
    key_store.provision(req.slot, req.key, req.provider);
    println!("SecretProxyTA: provisioned key in slot {}", req.slot);
    make_value_response(BIZ_SUCCESS, 0)
}

// ---------------------------------------------------------------------------
// CMD_REMOVE_KEY (0x0003)
//   params[0] ValueInput   — {a: slot_id, b: 0}
//   params[1] ValueOutput  — {a: biz_code, b: 0}
// ---------------------------------------------------------------------------

fn invoke_remove_key(params: Parameters, key_store: &mut KeyStore) -> TeeResponse {
    let slot = params.0.raw.value.a;
    if key_store.remove(slot) {
        println!("SecretProxyTA: removed key from slot {slot}");
        make_value_response(BIZ_SUCCESS, 0)
    } else {
        eprintln!("SecretProxyTA: slot {slot} not found");
        make_value_response(BIZ_ERR_KEY_NOT_FOUND, slot)
    }
}

// ---------------------------------------------------------------------------
// CMD_LIST_SLOTS (0x0004)
//   params[0] MemrefOutput — JSON Vec<u32> of occupied slot IDs
//   params[1] ValueOutput  — {a: BIZ_SUCCESS, b: slot_count}
// ---------------------------------------------------------------------------

fn invoke_list_slots(key_store: &KeyStore) -> TeeResponse {
    let slots = key_store.list_slots();
    let count = slots.len() as u32;
    let json = serde_json::to_vec(&slots).unwrap_or_default();
    let mut out = Parameters::default();
    out.0.param_type = ParamType::MemrefOutput;
    out.0.raw.data = json;
    out.1.param_type = ParamType::ValueOutput;
    out.1.raw.value = Value { a: BIZ_SUCCESS, b: count };
    TeeResponse::InvokeCommand { params: out, result: TEE_SUCCESS }
}

// ---------------------------------------------------------------------------
// CMD_ADD_WHITELIST (0x0005)
//   params[0] MemrefInput  — JSON {pattern: String}
//   params[1] ValueOutput  — {a: biz_code, b: 0}
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct AddWhitelistRequest {
    pattern: String,
}

fn invoke_add_whitelist(params: Parameters, whitelist: &mut Whitelist) -> TeeResponse {
    let payload = &params.0.raw.data;
    let req: AddWhitelistRequest = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("SecretProxyTA: CMD_ADD_WHITELIST bad JSON: {e}");
            return make_value_response(BIZ_ERR_BAD_JSON, 0);
        }
    };
    whitelist.add_entry(req.pattern.clone());
    println!("SecretProxyTA: added whitelist entry: {}", req.pattern);
    make_value_response(BIZ_SUCCESS, 0)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn format_panic_message(panic_info: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = panic_info.downcast_ref::<&str>() {
        format!("TLS panic: {s}")
    } else if let Some(s) = panic_info.downcast_ref::<String>() {
        format!("TLS panic: {s}")
    } else {
        "TLS panic: unknown cause".to_string()
    }
}

fn make_value_response(biz_code: u32, detail: u32) -> TeeResponse {
    let mut out = Parameters::default();
    out.1.param_type = ParamType::ValueOutput;
    out.1.raw.value = Value { a: biz_code, b: detail };
    TeeResponse::InvokeCommand { params: out, result: TEE_SUCCESS }
}

/// Load pre-provisioned keys from a JSON file on the TEE-side filesystem.
///
/// The file is baked into the rootfs at build time (via crate_rootfs --copy).
/// Linux side cannot read TEE-side filesystem — keys never leave the TEE.
///
/// Expected format (same as FilePersistence):
/// ```json
/// { "0": { "key": "sk-...", "provider": "minimax" } }
/// ```
fn load_tee_keys(key_store: &mut KeyStore) {
    const TEE_KEYS_PATH: &str = "/tee/keys.json";

    let content = match std::fs::read_to_string(TEE_KEYS_PATH) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            eprintln!("SecretProxyTA: failed to read {TEE_KEYS_PATH}: {e}");
            return;
        }
    };

    let keys: std::collections::HashMap<u32, key_store::KeySlot> =
        match serde_json::from_str(&content) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("SecretProxyTA: failed to parse {TEE_KEYS_PATH}: {e}");
                return;
            }
        };

    for (slot, key_slot) in &keys {
        key_store.provision(*slot, key_slot.key.clone(), key_slot.provider.clone());
    }

    println!(
        "SecretProxyTA: loaded {} pre-provisioned key(s) from TEE storage",
        keys.len()
    );
}
