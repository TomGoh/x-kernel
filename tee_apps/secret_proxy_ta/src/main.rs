//! SecretProxyTA — Trusted Application for secure LLM API key proxying.
//!
//! Runs inside a pKVM-protected x-kernel VM.  Receives GP TEE commands from
//! the CA via teec_cc_bridge, manages API keys in TEE Trusted Storage, and
//! drives TLS encryption/decryption via rustls for HTTPS relay.
//!
//! Communication chain:
//!   CA (host) → TEEC → virga TLS → teec_cc_bridge → Unix socket → this TA
//!
//! Supported modes (compile-time feature flags):
//!   - default:          TEEC relay (relay.rs) — no tls_forwarder needed
//!   - vsock-forwarder:  Legacy vsock:5001 → standalone tls_forwarder
//!   - direct-http:      Host testing with ureq (no TEE)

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
                eprintln!("SecretProxyTA: accepted new connection from bridge");
                #[cfg(not(any(feature = "direct-http", feature = "vsock-forwarder")))]
                let result = handle_connection(&mut conn, &mut key_store, &mut whitelist, &mut active_relay);
                #[cfg(any(feature = "direct-http", feature = "vsock-forwarder"))]
                let result = handle_connection(&mut conn, &mut key_store, &mut whitelist);

                match &result {
                    Ok(()) => eprintln!("SecretProxyTA: connection handled OK"),
                    Err(e) => eprintln!("SecretProxyTA: connection error: {e}"),
                }
            }
            Err(e) => eprintln!("SecretProxyTA: accept error: {e}"),
        }
    }
}

/// Handle a single bridge connection (relay mode).
///
/// Each Unix socket connection from `teec_cc_bridge` carries exactly one
/// TeeRequest/TeeResponse pair.  This function:
/// 1. Reads a length-prefixed bincode `TeeRequest` via [`read_request`]
/// 2. Dispatches to the appropriate command handler via [`dispatch`]
/// 3. Encodes the `TeeResponse` with bincode and writes it back
///
/// # Arguments
/// * `conn` - Unix socket stream from teec_cc_bridge
/// * `key_store` - mutable reference to the API key store
/// * `whitelist` - mutable reference to the URL whitelist
/// * `active_relay` - mutable reference to the current relay session state
///   (persists across multiple InvokeCommand calls within the same TEEC session)
///
/// # Returns
/// `Ok(())` on success, or `io::Error` on socket/encoding failure.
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

/// Handle a single bridge connection (legacy vsock-forwarder / direct-http mode).
/// Same as the relay-mode version but without `active_relay` state since
/// the legacy path executes the full HTTP request in a single InvokeCommand.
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

/// Read a length-prefixed bincode `TeeRequest` from the Unix socket.
///
/// Wire format (matching teec_cc_bridge's output):
///   `[4 bytes: native-endian u32 length] [N bytes: bincode payload]`
///
/// # Arguments
/// * `conn` - Unix socket stream to read from
///
/// # Returns
/// The decoded `TeeRequest`, or `io::Error` on read/decode failure.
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

/// Dispatch a `TeeRequest` to the appropriate handler (relay mode).
///
/// Handles the full GP TEE lifecycle:
/// - `OpenSession`: accepts any UUID, returns session_id=1 (single-session model)
/// - `CloseSession`: clears any active relay session to prevent state leaks
/// - `InvokeCommand`: routes to one of 6 command handlers based on `cmd_id`:
///   - `CMD_PROXY_REQUEST (0x0001)` → [`invoke_proxy_relay`] (starts relay session)
///   - `CMD_RELAY_DATA (0x0006)` → [`invoke_relay_data`] (relay round-trip)
///   - `CMD_PROVISION_KEY (0x0002)` → [`invoke_provision_key`]
///   - `CMD_REMOVE_KEY (0x0003)` → [`invoke_remove_key`]
///   - `CMD_LIST_SLOTS (0x0004)` → [`invoke_list_slots`]
///   - `CMD_ADD_WHITELIST (0x0005)` → [`invoke_add_whitelist`]
/// - `RequestCancellation`: acknowledged but no-op
/// - `Panic`: returns TEE_ERROR_NOT_SUPPORTED
///
/// # Arguments
/// * `req` - the decoded TeeRequest from the bridge
/// * `key_store` - mutable API key store
/// * `whitelist` - mutable URL whitelist
/// * `active_relay` - mutable relay session state (None if no active session)
///
/// # Returns
/// A `TeeResponse` to send back through the bridge to the CA.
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

/// CMD_PROXY_REQUEST (0x0001) — relay mode (default).
///
/// Initiates a TEEC relay session for proxying an HTTPS request to an LLM API.
///
/// # Logic
/// 1. Deserialize `params[0]` as JSON `ProxyRequest` (key_id, endpoint_url,
///    method, headers, body).  Return `BIZ_ERR_BAD_JSON` on parse failure.
/// 2. Call `prepare_proxy_request()` to validate whitelist and inject the
///    `Authorization: Bearer <key>` header from the key store.  Return
///    `BIZ_ERR_FORBIDDEN` or `BIZ_ERR_KEY_NOT_FOUND` on validation failure.
/// 3. Create a `RelaySession` via `RelaySession::new()`, which configures
///    rustls with Mozilla root certificates and generates the TLS ClientHello.
///    The entire rustls call is wrapped in `catch_unwind` to handle panics
///    from ring/rustls in the x-kernel environment.
/// 4. Store the session in `active_relay` for subsequent `CMD_RELAY_DATA` calls.
/// 5. Return `BIZ_RELAY_START` with the target "host:port" in `params[2]` and
///    the initial TLS bytes (ClientHello) in `params[3]`.
///
/// # TEEC Parameters
/// - `params[0]` MemrefInput:  JSON `ProxyRequest`
/// - `params[1]` ValueOutput:  `{a: BIZ_RELAY_START, b: 0}` on success,
///                             or `{a: BIZ_ERR_*, b: error_code}` on failure
/// - `params[2]` MemrefOutput: target address string `"host:port"`
/// - `params[3]` MemrefOutput: initial TLS bytes (~300-1500 bytes ClientHello)
///
/// # Returns
/// `TeeResponse::InvokeCommand` with the populated output parameters.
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

/// CMD_RELAY_DATA (0x0006) — process one relay round-trip.
///
/// Pumps the rustls TLS state machine with ciphertext received from the CA's
/// TCP connection to the LLM API server.
///
/// # Logic
/// 1. Retrieve the active `RelaySession` from `active_relay`.  Return
///    `BIZ_ERR_TRANSPORT` if no session is active (CA called relay_data
///    without a prior proxy_request).
/// 2. Call `session.process_relay(server_data)` with the ciphertext from
///    `params[0]`.  The call is wrapped in `catch_unwind` for panic safety.
/// 3. Map the `RelayResult` to a TEEC response:
///    - `Continue`: TLS handshake in progress.  `params[2]` contains outgoing
///      TLS bytes for the CA to send to the server.
///    - `Streaming`: SSE streaming mode — `params[2]` contains decrypted HTTP
///      plaintext (headers on first chunk, then SSE body).  `params[3]` has
///      any outgoing TLS bytes.  TA does NOT accumulate the response.
///    - `Done`: response complete.  For non-streaming: `params[2]` has the full
///      JSON `ProxyResponse`, `params[1].b` has the HTTP status code.  For
///      streaming: `params[2]` is empty (all data was returned via Streaming).
///      `params[3]` may contain final TLS bytes (e.g. close_notify).
///      The relay session is cleared (`active_relay = None`).
///    - `Error`: unrecoverable TLS/HTTP error.  Session is cleared.
///    - Panic: caught and mapped to `BIZ_ERR_TRANSPORT`.  Session is cleared.
///
/// # TEEC Parameters
/// - `params[0]` MemrefInput:  ciphertext from TCP server
/// - `params[1]` ValueInOut:  **input** `a=1` iff upstream TCP reached EOF (`read`→0);
///   **output** `{a: BIZ_RELAY_* , b: detail}`. Legacy ValueOutput CA: empty
///   ciphertext buffer is treated as EOF (cannot represent pump-only empty).
/// - `params[2]` MemrefOutput: content depends on status (see above)
/// - `params[3]` MemrefOutput: outgoing TLS bytes (STREAMING/DONE)
///
/// # Returns
/// `TeeResponse::InvokeCommand` with the populated output parameters.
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

    let tcp_eof = match params.1.param_type {
        ParamType::ValueInout => params.1.raw.value.a != 0,
        // Legacy CA: empty ciphertext buffer meant EOF (cannot represent pump-only empty).
        _ => server_data.is_empty(),
    };

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session.process_relay(server_data, tcp_eof)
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

/// CMD_PROXY_REQUEST (0x0001) — legacy mode (vsock-forwarder / direct-http).
///
/// Unlike the relay mode, this executes the **entire** HTTP request in a
/// single TEEC InvokeCommand call:
/// 1. Deserialize `ProxyRequest` from `params[0]`
/// 2. Call `proxy::handle_proxy()` which runs the executor (ureq for direct-http,
///    or tls_proxy::execute_via_tls_forwarder for vsock-forwarder mode)
/// 3. On success: serialize `ProxyResponse` to `params[2]`, set `params[1]` to
///    `{a: BIZ_SUCCESS, b: http_status}`
/// 4. On error: map error code to `BIZ_ERR_*` in `params[1]`
///
/// # TEEC Parameters
/// - `params[0]` MemrefInput:  JSON `ProxyRequest`
/// - `params[1]` ValueOutput:  `{a: biz_code, b: http_status_or_error}`
/// - `params[2]` MemrefOutput: JSON `ProxyResponse` (only on `BIZ_SUCCESS`)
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

/// JSON payload for CMD_PROVISION_KEY.
#[derive(serde::Deserialize)]
struct ProvisionKeyRequest {
    slot: u32,
    key: String,
    provider: String,
}

/// CMD_PROVISION_KEY (0x0002) — store an API key in a named slot.
///
/// # Logic
/// 1. Deserialize `params[0]` as JSON `{slot, key, provider}`.
///    Return `BIZ_ERR_BAD_JSON` on parse failure.
/// 2. Call `key_store.provision(slot, key, provider)` which stores the key
///    in memory and immediately persists via the configured backend
///    (FilePersistence for dev, TeePersistence for production TEE storage).
/// 3. Return `BIZ_SUCCESS`.
///
/// # TEEC Parameters
/// - `params[0]` MemrefInput:  JSON `{"slot": 0, "key": "sk-...", "provider": "minimax"}`
/// - `params[1]` ValueOutput:  `{a: BIZ_SUCCESS, b: 0}` or `{a: BIZ_ERR_BAD_JSON, b: 0}`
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

/// CMD_REMOVE_KEY (0x0003) — remove an API key from a slot.
///
/// # Logic
/// 1. Read `slot_id` from `params[0].value.a` (ValueInput, not MemrefInput,
///    since a slot ID is a single u32 — no JSON needed).
/// 2. Call `key_store.remove(slot)`.  If the slot existed, return `BIZ_SUCCESS`.
///    If not, return `{a: BIZ_ERR_KEY_NOT_FOUND, b: slot_id}`.
///
/// # TEEC Parameters
/// - `params[0]` ValueInput:   `{a: slot_id, b: 0}`
/// - `params[1]` ValueOutput:  `{a: BIZ_SUCCESS, b: 0}` or
///                             `{a: BIZ_ERR_KEY_NOT_FOUND, b: slot_id}`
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

/// CMD_LIST_SLOTS (0x0004) — return all occupied key slot IDs.
///
/// # Logic
/// 1. Call `key_store.list_slots()` to get a sorted `Vec<u32>` of occupied IDs.
/// 2. Serialize as JSON array (e.g. `[0, 1, 7]`) into `params[0]`.
/// 3. Set `params[1]` to `{a: BIZ_SUCCESS, b: slot_count}`.
///
/// # TEEC Parameters
/// - `params[0]` MemrefOutput: JSON `Vec<u32>` (e.g. `[0, 1, 7]`)
/// - `params[1]` ValueOutput:  `{a: BIZ_SUCCESS, b: number_of_slots}`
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

/// JSON payload for CMD_ADD_WHITELIST.
#[derive(serde::Deserialize)]
struct AddWhitelistRequest {
    pattern: String,
}

/// CMD_ADD_WHITELIST (0x0005) — add a URL prefix pattern to the whitelist.
///
/// # Logic
/// 1. Deserialize `params[0]` as JSON `{"pattern": "https://api.example.com/"}`.
///    Return `BIZ_ERR_BAD_JSON` on parse failure.
/// 2. Call `whitelist.add_entry(pattern)` which appends the pattern (deduplicates)
///    and persists non-default entries to disk/TEE storage.
/// 3. Return `BIZ_SUCCESS`.
///
/// The whitelist uses prefix matching: `endpoint_url.starts_with(pattern)`.
/// Built-in defaults (minimax, moonshot) are always present and cannot be removed.
///
/// # TEEC Parameters
/// - `params[0]` MemrefInput:  JSON `{"pattern": "https://..."}`
/// - `params[1]` ValueOutput:  `{a: BIZ_SUCCESS, b: 0}` or `{a: BIZ_ERR_BAD_JSON, b: 0}`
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

/// Extract a human-readable message from a caught panic payload.
///
/// ring and rustls may panic in the x-kernel environment when a syscall
/// (e.g. getrandom, clock_gettime) is not fully supported.  All TLS calls
/// are wrapped in `catch_unwind`; this function formats the caught panic
/// as a loggable string.
///
/// # Arguments
/// * `panic_info` - the `Box<dyn Any + Send>` from `catch_unwind`'s `Err`
///
/// # Returns
/// A string like `"TLS panic: <message>"` or `"TLS panic: unknown cause"`.
fn format_panic_message(panic_info: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = panic_info.downcast_ref::<&str>() {
        format!("TLS panic: {s}")
    } else if let Some(s) = panic_info.downcast_ref::<String>() {
        format!("TLS panic: {s}")
    } else {
        "TLS panic: unknown cause".to_string()
    }
}

/// Build a `TeeResponse::InvokeCommand` with only `params[1]` as ValueOutput.
///
/// Used by commands that return a business code + optional detail value
/// without any MemrefOutput data (e.g. provision-key success, error responses).
///
/// # Arguments
/// * `biz_code` - business result code (e.g. `BIZ_SUCCESS`, `BIZ_ERR_BAD_JSON`)
/// * `detail` - secondary value (e.g. HTTP status code, slot ID on error, or 0)
///
/// # Returns
/// `TeeResponse::InvokeCommand { params[1].value = {a: biz_code, b: detail}, result: TEE_SUCCESS }`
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
