//! teec_cc_bridge — GP TEE protocol bridge between the CA and TA.
//!
//! Runs inside the x-kernel TEE VM.  Listens on vsock port 9999 via the
//! virga server (xtransport, pKVM-safe), accepts TLS connections from the
//! CA's rust-libteec client, and forwards GP TEE requests to the appropriate
//! TA via Unix sockets.
//!
//! # Communication chain
//! ```text
//! CA (host, rust-libteec)
//!   → virga TLS (SM4-128-GCM with SM3, PSK-based)
//!   → vsock port 9999 (xtransport, works across pKVM boundary)
//!   → this bridge (TEE userspace)
//!   → Unix socket /tmp/{ta-uuid}.sock
//!   → TA process (e.g. secret_proxy_ta)
//! ```
//!
//! # Protocol translation
//! The bridge translates between two wire formats:
//! - **Inbound** (CA → bridge): postcard-serialized `CcRequest` with
//!   `PacketHeader` (8-byte type + 8-byte size) and 512-byte chunked
//!   reads with 4-byte keepalive ACKs.
//! - **Outbound** (bridge → TA): bincode-serialized `TeeRequest` with
//!   4-byte native-endian length prefix.
//!
//! The bridge does NOT inspect `cmd_id` or parameter contents — it is
//! completely transparent to the business logic.  This means new commands
//! (e.g. CMD_RELAY_DATA for the TEEC relay protocol) work without any
//! bridge changes.
//!
//! # TLS configuration
//! Uses SM4-128-GCM with SM3 hash (Chinese national cryptography standard),
//! PSK-based authentication derived from deterministic key material.

use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    sync::Arc,
};

use bincode::{Decode, Encode, config};
use bytemuck::{Pod, Zeroable};
use log::{debug, error, info, warn};
use mbedtls::{
    hash::{Md, Type},
    rng::CtrDrbg,
    ssl::{
        CipherSuite::{
            DhePskWithSm4128GcmSm3, EcdhePskWithSm4128GcmSm3, PskWithSm4128GcmSm3,
            RsaPskWithSm4128GcmSm3,
        },
        Config, Context,
        config::{Endpoint, Preset, Transport},
    },
};
use postcard::{from_bytes, to_allocvec};
use serde::{Deserialize, Serialize};
use virga::server::{ServerConfig, ServerManager};

/// Vsock port the bridge listens on.  The CA's rust-libteec connects here.
const VSOCK_PORT: u32 = 9999;
/// Chunk size for the keepalive ACK protocol (must match rust-libteec client).
const CHUNK_SIZE: u32 = 4096;
/// PSK derivation inputs — deterministic key shared between CA and bridge.
const PKG: &str = "cc-utils";
const KYLINOS: &str = "www.kylinos.cn";
const TEEC: &str = "libcc_teec";
/// GP TEE error code returned when the bridge cannot forward to the TA.
const TEE_ERROR_COMMUNICATION: u32 = 0xFFFF000E;

/// GP TEE operation type — identifies what kind of TEEC call this is.
/// Decoded from the `data_type` field of the [`PacketHeader`].
#[derive(Debug, PartialEq, Eq)]
enum PacketType {
    Unknown = 0,
    OpenSession = 1,
    CloseSession = 2,
    InvokeCommand = 3,
    RequestCancellation = 4,
}

impl From<u64> for PacketType {
    fn from(value: u64) -> Self {
        match value {
            1 => PacketType::OpenSession,
            2 => PacketType::CloseSession,
            3 => PacketType::InvokeCommand,
            4 => PacketType::RequestCancellation,
            _ => PacketType::Unknown,
        }
    }
}

/// Fixed-size header preceding each TEEC request on the TLS stream.
/// Read as raw bytes via `bytemuck::from_bytes` (16 bytes, C layout).
#[repr(C)]
#[derive(Debug, Copy, Clone, Pod, Zeroable)]
struct PacketHeader {
    /// Operation type (1=OpenSession, 2=CloseSession, 3=InvokeCommand, 4=Cancel).
    data_type: u64,
    /// Size of the postcard-encoded payload that follows this header.
    data_size: u64,
}

/// Inbound request from the CA (postcard-serialized).
/// "Cc" = Confidential Computing — the wire format used by rust-libteec.
#[derive(Serialize, Deserialize)]
enum CcRequest {
    OpenSession {
        uuid: String,
        connection_method: u32,
        params: CcParameters,
    },
    CloseSession {
        session_id: u32,
    },
    InvokeCommand {
        session_id: u32,
        cmd_id: u32,
        params: CcParameters,
    },
    RequestCancellation {
        session_id: u32,
    },
}

/// Outbound response to the CA (postcard-serialized).
#[derive(Serialize, Deserialize)]
enum CcResponse {
    OpenSession { session_id: u32, result: u32 },
    CloseSession { result: u32 },
    InvokeCommand { params: CcParameters, result: u32 },
    RequestCancellation { result: u32 },
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct CcParameters(CcParameter, CcParameter, CcParameter, CcParameter);

#[derive(Serialize, Deserialize, Default, Clone)]
struct CcParameter {
    param: CcParam,
    param_type: CcParamType,
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct CcParam {
    data: Vec<u8>,
    value: CcValue,
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct CcValue {
    a: u32,
    b: u32,
}

#[derive(Serialize, Deserialize, Default, Clone, Copy)]
enum CcParamType {
    #[default]
    None = 0,
    ValueInput = 1,
    ValueOutput = 2,
    ValueInout = 3,
    MemrefInput = 5,
    MemrefOutput = 6,
    MemrefInout = 7,
}

/// Request forwarded to the TA (bincode-serialized).
/// "Tee" = Trusted Execution Environment — the wire format on the Unix socket
/// between this bridge and the TA process.
#[derive(Encode, Decode, Clone)]
enum TeeRequest {
    OpenSession {
        uuid: String,
        connection_method: u32,
        params: TeeParameters,
    },
    CloseSession {
        session_id: u32,
    },
    InvokeCommand {
        session_id: u32,
        cmd_id: u32,
        params: TeeParameters,
    },
    RequestCancellation {
        session_id: u32,
    },
}

/// Response received from the TA (bincode-serialized).
#[derive(Encode, Decode)]
enum TeeResponse {
    OpenSession { session_id: u32, result: u32 },
    CloseSession { result: u32 },
    InvokeCommand { params: TeeParameters, result: u32 },
    RequestCancellation { result: u32 },
}

#[derive(Encode, Decode, Clone)]
struct TeeParameters(TeeParameter, TeeParameter, TeeParameter, TeeParameter);

#[derive(Encode, Decode, Clone)]
struct TeeParameter {
    raw: TeeParam,
    param_type: TeeParamType,
}

#[derive(Encode, Decode, Clone)]
struct TeeParam {
    data: Vec<u8>,
    value: TeeValue,
}

#[derive(Encode, Decode, Clone, Copy)]
struct TeeValue {
    a: u32,
    b: u32,
}

#[derive(Encode, Decode, Clone, Copy)]
enum TeeParamType {
    None = 0,
    ValueInput = 1,
    ValueOutput = 2,
    ValueInout = 3,
    MemrefInput = 5,
    MemrefOutput = 6,
    MemrefInout = 7,
}

/// Generate the Pre-Shared Key (PSK) for the TLS connection.
///
/// Deterministically derives a 32-byte key using SM3 hash of three fixed
/// strings: KYLINOS + PKG + TEEC.  Both the CA (rust-libteec) and the bridge
/// use the same derivation, so they can authenticate each other without
/// exchanging certificates.
///
/// # Returns
/// 32-byte PSK on success, or `mbedtls::Error` if SM3 hashing fails.
fn generate_psk() -> Result<[u8; 32], mbedtls::Error> {
    let mut psk = [0u8; 32];
    let mut ctx = Md::new(Type::SM3)?;
    ctx.update(KYLINOS.as_bytes())?;
    ctx.update(PKG.as_bytes())?;
    ctx.update(TEEC.as_bytes())?;
    let _ = ctx.finish(&mut psk);
    Ok(psk)
}

/// Convert CC (Confidential Computing) parameters to TEE parameters.
///
/// Maps each of the 4 parameters from the postcard `CcParameter` format
/// (used by rust-libteec on the CA side) to the bincode `TeeParameter`
/// format (used by the TA on the Unix socket side).
///
/// The data and values are copied as-is — only the wrapper types differ.
/// This is why the bridge is transparent to `cmd_id` and parameter content.
fn map_params_to_tee(in_params: CcParameters) -> TeeParameters {
    fn one(p: CcParameter) -> TeeParameter {
        TeeParameter {
            raw: TeeParam {
                data: p.param.data,
                value: TeeValue {
                    a: p.param.value.a,
                    b: p.param.value.b,
                },
            },
            param_type: match p.param_type {
                CcParamType::None => TeeParamType::None,
                CcParamType::ValueInput => TeeParamType::ValueInput,
                CcParamType::ValueOutput => TeeParamType::ValueOutput,
                CcParamType::ValueInout => TeeParamType::ValueInout,
                CcParamType::MemrefInput => TeeParamType::MemrefInput,
                CcParamType::MemrefOutput => TeeParamType::MemrefOutput,
                CcParamType::MemrefInout => TeeParamType::MemrefInout,
            },
        }
    }
    TeeParameters(
        one(in_params.0),
        one(in_params.1),
        one(in_params.2),
        one(in_params.3),
    )
}

/// Convert TEE parameters back to CC parameters (reverse of [`map_params_to_tee`]).
///
/// Used for the response path: TA → bridge → CA.
fn map_params_to_cc(in_params: TeeParameters) -> CcParameters {
    fn one(p: TeeParameter) -> CcParameter {
        CcParameter {
            param: CcParam {
                data: p.raw.data,
                value: CcValue {
                    a: p.raw.value.a,
                    b: p.raw.value.b,
                },
            },
            param_type: match p.param_type {
                TeeParamType::None => CcParamType::None,
                TeeParamType::ValueInput => CcParamType::ValueInput,
                TeeParamType::ValueOutput => CcParamType::ValueOutput,
                TeeParamType::ValueInout => CcParamType::ValueInout,
                TeeParamType::MemrefInput => CcParamType::MemrefInput,
                TeeParamType::MemrefOutput => CcParamType::MemrefOutput,
                TeeParamType::MemrefInout => CcParamType::MemrefInout,
            },
        }
    }
    CcParameters(
        one(in_params.0),
        one(in_params.1),
        one(in_params.2),
        one(in_params.3),
    )
}

/// Forward a TeeRequest to the TA via Unix socket and read the TeeResponse.
///
/// # Logic
/// 1. Determine the socket path: for `OpenSession`, extract the UUID from the
///    request.  For other requests, use the `uuid_for_path` from the active session.
///    The path is `/tmp/{uuid}.sock` (e.g. `/tmp/a3f79c15-...sock`).
/// 2. Connect to the TA's Unix socket.
/// 3. Encode the `TeeRequest` with bincode, prepend 4-byte native-endian length.
/// 4. Write length + payload to the socket.
/// 5. Read the bincode `TeeResponse` from the socket (up to 8KB).
/// 6. Decode and return the response.
///
/// Each call opens a new Unix socket connection.  The TA's `handle_connection`
/// reads exactly one request and writes one response per connection.
///
/// # Arguments
/// * `req` - the TeeRequest to forward
/// * `uuid_for_path` - cached UUID from OpenSession (None for OpenSession itself)
///
/// # Returns
/// The TA's `TeeResponse`, or `io::Error` if the socket is unreachable or
/// the response cannot be decoded.
fn forward_to_ta(req: TeeRequest, uuid_for_path: Option<&str>) -> std::io::Result<TeeResponse> {
    let path = match (&req, uuid_for_path) {
        (TeeRequest::OpenSession { uuid, .. }, _) => format!("/tmp/{uuid}.sock"),
        (_, Some(uuid)) => format!("/tmp/{uuid}.sock"),
        _ => return Err(std::io::Error::other("missing uuid for non-open request")),
    };

    let mut sock = UnixStream::connect(&path)
        .map_err(|e| {
            error!("forward_to_ta: connect to {path} failed: {e}");
            e
        })?;
    info!("forward_to_ta: connected to {path}");
    let payload = bincode::encode_to_vec(req, config::standard())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let len_val = payload.len();
    let len = (len_val as u32).to_ne_bytes();
    info!("forward_to_ta: writing {len_val} bytes payload to TA");
    if let Err(e) = sock.write_all(&len) {
        error!("forward_to_ta: write len ({} bytes) failed: {e}", len.len());
        return Err(e);
    }
    if let Err(e) = sock.write_all(&payload) {
        error!("forward_to_ta: write payload ({len_val} bytes) failed: {e}");
        return Err(e);
    }
    info!("forward_to_ta: payload written successfully ({len_val} bytes)");

    // Read the TA's response, which may exceed 8KB for relay payloads.
    // Read in a loop, attempting bincode decode after each chunk.
    // Once a valid TeeResponse is decoded, return immediately (don't wait
    // for EOF — the TA keeps the socket open for the connection lifetime).
    let mut buf = Vec::with_capacity(64 * 1024);
    let mut tmp = [0u8; 65536];
    let mut read_count = 0u32;
    loop {
        let n = sock.read(&mut tmp)?;
        read_count += 1;
        if n == 0 {
            info!("forward_to_ta: read EOF after {read_count} reads, {total} bytes total", total = buf.len());
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        info!("forward_to_ta: read #{read_count}: {n} bytes (total {})", buf.len());
        if let Ok((resp, consumed)) = bincode::decode_from_slice::<TeeResponse, _>(&buf, config::standard()) {
            info!("forward_to_ta: decoded response after {} bytes ({consumed} consumed)", buf.len());
            return Ok(resp);
        }
        // Not decodable yet — need more data
        debug!("forward_to_ta: partial read, need more data (have {} bytes)", buf.len());
    }
    if buf.is_empty() {
        warn!("forward_to_ta: TA socket closed with empty response");
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "ta socket closed",
        ));
    }
    info!("forward_to_ta: attempting final decode on {} bytes (EOF)", buf.len());
    let (resp, _) = bincode::decode_from_slice::<TeeResponse, _>(&buf, config::standard())
        .map_err(|e| {
            error!("forward_to_ta: decode failed on {} bytes: {e}", buf.len());
            std::io::Error::other(format!("decode failed ({} bytes): {e}", buf.len()))
        })?;
    Ok(resp)
}

/// Handle one TLS connection from a CA client.
///
/// A single TEEC session (OpenSession → InvokeCommand* → CloseSession) runs
/// over one TLS connection.  This function loops reading requests until the
/// client disconnects (EOF on the TLS stream).
///
/// # Per-request logic
/// 1. Read 16-byte `PacketHeader` from the TLS stream (type + payload size).
/// 2. Read the postcard-encoded payload in 512-byte chunks.  After each chunk,
///    send a 4-byte keepalive ACK (`[0u8; 4]`) — required by rust-libteec.
/// 3. Deserialize `CcRequest` from postcard bytes.
/// 4. Convert `CcParameters` → `TeeParameters` via [`map_params_to_tee`].
/// 5. Forward the `TeeRequest` to the TA via [`forward_to_ta`] (Unix socket).
/// 6. If forwarding fails, return `TEE_ERROR_COMMUNICATION` to the CA.
/// 7. Convert the TA's `TeeResponse` back to `CcResponse` via [`map_params_to_cc`].
/// 8. Encode with postcard, write 4-byte length + payload back through TLS.
///
/// # Arguments
/// * `tls` - established TLS context over a virga server connection
///
/// # Returns
/// `Ok(())` when the client disconnects cleanly (EOF).
/// `Err(io::Error)` on protocol errors or TLS failures.
fn handle_one_connection(mut tls: Context<virga::VirgeServer>) -> std::io::Result<()> {
    let mut active_uuid: Option<String> = None;
    loop {
        let mut header_buf = [0u8; std::mem::size_of::<PacketHeader>()];
        if let Err(e) = tls.read_exact(&mut header_buf) {
            if e.kind() != std::io::ErrorKind::UnexpectedEof {
                warn!("bridge read header error: {e}");
            }
            return Ok(());
        }
        let header = *bytemuck::from_bytes::<PacketHeader>(&header_buf);
        let packet_type = PacketType::from(header.data_type);

        let mut body = vec![0u8; header.data_size as usize];
        // rust-libteec client expects a 4-byte keepalive ACK after each sent chunk.
        // We must mirror that behavior while receiving request payload.
        let mut offset = 0usize;
        while offset < body.len() {
            let step = (body.len() - offset).min(CHUNK_SIZE as usize);
            tls.read_exact(&mut body[offset..offset + step])?;
            tls.write_all(&[0u8; 4])?;
            offset += step;
        }

        let cc_req: CcRequest =
            from_bytes(&body).map_err(|e| std::io::Error::other(format!("bad postcard req: {e}")))?;

        let tee_req = match cc_req {
            CcRequest::OpenSession {
                uuid,
                connection_method,
                params,
            } => {
                info!("teec_cc_bridge: OpenSession uuid={uuid}");
                active_uuid = Some(uuid.clone());
                TeeRequest::OpenSession {
                    uuid,
                    connection_method,
                    params: map_params_to_tee(params),
                }
            }
            CcRequest::CloseSession { session_id } => {
                info!("teec_cc_bridge: CloseSession session_id={session_id}");
                TeeRequest::CloseSession { session_id }
            }
            CcRequest::InvokeCommand {
                session_id,
                cmd_id,
                params,
            } => {
                info!("teec_cc_bridge: InvokeCommand session_id={session_id}, cmd_id={cmd_id}");
                TeeRequest::InvokeCommand {
                    session_id,
                    cmd_id,
                    params: map_params_to_tee(params),
                }
            }
            CcRequest::RequestCancellation { session_id } => {
                TeeRequest::RequestCancellation { session_id }
            }
        };

        if packet_type == PacketType::Unknown {
            return Err(std::io::Error::other("unknown packet type"));
        }

        let req_for_fallback = tee_req.clone();
        let tee_resp = match forward_to_ta(tee_req, active_uuid.as_deref()) {
            Ok(resp) => resp,
            Err(e) => {
                warn!("teec_cc_bridge: forward_to_ta failed: {e}");
                match req_for_fallback {
                    TeeRequest::OpenSession { .. } => TeeResponse::OpenSession {
                        session_id: 0,
                        result: TEE_ERROR_COMMUNICATION,
                    },
                    TeeRequest::CloseSession { .. } => TeeResponse::CloseSession {
                        result: TEE_ERROR_COMMUNICATION,
                    },
                    TeeRequest::InvokeCommand { params, .. } => TeeResponse::InvokeCommand {
                        params,
                        result: TEE_ERROR_COMMUNICATION,
                    },
                    TeeRequest::RequestCancellation { .. } => TeeResponse::RequestCancellation {
                        result: TEE_ERROR_COMMUNICATION,
                    },
                }
            }
        };
        debug!("teec_cc_bridge: TA response received");
        let cc_resp = match tee_resp {
            TeeResponse::OpenSession { session_id, result } => {
                CcResponse::OpenSession { session_id, result }
            }
            TeeResponse::CloseSession { result } => CcResponse::CloseSession { result },
            TeeResponse::InvokeCommand { params, result } => CcResponse::InvokeCommand {
                params: map_params_to_cc(params),
                result,
            },
            TeeResponse::RequestCancellation { result } => {
                CcResponse::RequestCancellation { result }
            }
        };

        let resp_body = to_allocvec(&cc_resp)
            .map_err(|e| std::io::Error::other(format!("postcard resp encode failed: {e}")))?;
        let len = (resp_body.len() as u32).to_ne_bytes();
        tls.write_all(&len)?;
        tls.write_all(&resp_body)?;
        tls.flush()?;
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    info!("teec_cc_bridge: starting on vsock any:{VSOCK_PORT}");

    let mut manager = ServerManager::new(ServerConfig::new(u32::MAX, VSOCK_PORT, CHUNK_SIZE, false));
    manager.start()?;

    loop {
        let server = match manager.accept() {
            Ok(s) => s,
            Err(e) => {
                warn!("accept failed: {e}");
                continue;
            }
        };
        info!("teec_cc_bridge: got new virga connection");

        let entropy = Arc::new(mbedtls::rng::OsEntropy::new());
        let rng = Arc::new(CtrDrbg::new(entropy, None)?);
        let psk = generate_psk()?;
        let suites = vec![
            EcdhePskWithSm4128GcmSm3.into(),
            DhePskWithSm4128GcmSm3.into(),
            RsaPskWithSm4128GcmSm3.into(),
            PskWithSm4128GcmSm3.into(),
            0,
        ];

        let mut conf = Config::new(Endpoint::Server, Transport::Stream, Preset::Default);
        conf.set_rng(rng);
        conf.set_ciphersuites(Arc::new(suites));
        conf.set_psk(&psk, PKG)?;

        let mut tls = Context::new(Arc::new(conf));
        if let Err(e) = tls.establish(server, None) {
            warn!("teec_cc_bridge: tls handshake failed: {e}");
            continue;
        }

        if let Err(e) = handle_one_connection(tls) {
            error!("teec_cc_bridge: connection loop error: {e}");
        }
    }
}
