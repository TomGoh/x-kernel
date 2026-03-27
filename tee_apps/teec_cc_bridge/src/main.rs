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

const VSOCK_PORT: u32 = 9999;
const CHUNK_SIZE: u32 = 512;
const PKG: &str = "cc-utils";
const KYLINOS: &str = "www.kylinos.cn";
const TEEC: &str = "libcc_teec";
const TEE_ERROR_COMMUNICATION: u32 = 0xFFFF000E;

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

#[repr(C)]
#[derive(Debug, Copy, Clone, Pod, Zeroable)]
struct PacketHeader {
    data_type: u64,
    data_size: u64,
}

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

fn generate_psk() -> Result<[u8; 32], mbedtls::Error> {
    let mut psk = [0u8; 32];
    let mut ctx = Md::new(Type::SM3)?;
    ctx.update(KYLINOS.as_bytes())?;
    ctx.update(PKG.as_bytes())?;
    ctx.update(TEEC.as_bytes())?;
    let _ = ctx.finish(&mut psk);
    Ok(psk)
}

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

fn forward_to_ta(req: TeeRequest, uuid_for_path: Option<&str>) -> std::io::Result<TeeResponse> {
    let path = match (&req, uuid_for_path) {
        (TeeRequest::OpenSession { uuid, .. }, _) => format!("/tmp/{uuid}.sock"),
        (_, Some(uuid)) => format!("/tmp/{uuid}.sock"),
        _ => return Err(std::io::Error::other("missing uuid for non-open request")),
    };

    let mut sock = UnixStream::connect(path)?;
    let payload = bincode::encode_to_vec(req, config::standard())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let len = (payload.len() as u32).to_ne_bytes();
    sock.write_all(&len)?;
    sock.write_all(&payload)?;

    let mut buf = vec![0u8; 8192];
    let n = sock.read(&mut buf)?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "ta socket closed",
        ));
    }
    let (resp, _) = bincode::decode_from_slice::<TeeResponse, _>(&buf[..n], config::standard())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(resp)
}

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
