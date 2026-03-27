mod framing;
mod http_builder;
mod http_parser;
mod key_store;
mod protocol;
mod proxy;
#[cfg(not(feature = "direct-http"))]
mod tls_diag;
#[cfg(not(feature = "direct-http"))]
mod tls_proxy;
mod vsock;
mod whitelist;
#[allow(dead_code)]
mod tee_persistence;

use framing::{read_message, write_message};
use key_store::KeyStore;
use protocol::{ClientMessage, ServerMessage};
use whitelist::Whitelist;

const UNIX_SOCKET_PATH: &str = "/tmp/secret_proxy_ta.sock";
const VSOCK_PORT: u32 = 5000;

fn main() {
    println!("SecretProxyTA: starting (Phase 3)");

    // Initialize persistence backend:
    //   direct-http → FilePersistence (host testing, no TEE kernel available)
    //   tee (without direct-http) → TeePersistence (real TEE environment)
    //   neither → FilePersistence (fallback)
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

    // Load pre-provisioned keys from TEE-side file (if exists).
    // Keys are baked into the rootfs at build time — Linux side never sees them.
    load_tee_keys(&mut key_store);

    let wl_persistence = Box::new(whitelist::FileWhitelistPersistence::from_env_or_default());
    let mut whitelist = whitelist::Whitelist::with_persistence(wl_persistence);

    // Select transport: "vsock" for TEE/QEMU, "unix" for host testing
    let transport = std::env::var("PROXY_TRANSPORT").unwrap_or_else(|_| {
        // Auto-detect: if /tee/ directory exists, we're inside x-kernel
        if std::path::Path::new("/tee").exists() {
            "vsock".into()
        } else {
            "unix".into()
        }
    });

    match transport.as_str() {
        "vsock" => run_vsock_server(&mut key_store, &mut whitelist),
        _ => run_unix_server(&mut key_store, &mut whitelist),
    }
}

fn run_unix_server(key_store: &mut KeyStore, whitelist: &mut whitelist::Whitelist) {
    use std::os::unix::net::UnixListener;

    let _ = std::fs::remove_file(UNIX_SOCKET_PATH);
    let listener = UnixListener::bind(UNIX_SOCKET_PATH).unwrap_or_else(|e| {
        eprintln!("SecretProxyTA: failed to bind {UNIX_SOCKET_PATH}: {e}");
        std::process::exit(1);
    });
    println!("SecretProxyTA: listening on {UNIX_SOCKET_PATH} (unix mode)");

    for stream in listener.incoming() {
        match stream {
            Ok(mut conn) => handle_connection(&mut conn, key_store, whitelist),
            Err(e) => eprintln!("SecretProxyTA: accept error: {e}"),
        }
    }
}

fn run_vsock_server(key_store: &mut KeyStore, whitelist: &mut whitelist::Whitelist) {
    let listener = vsock::VsockListener::bind(VSOCK_PORT).unwrap_or_else(|e| {
        eprintln!("SecretProxyTA: failed to bind vsock port {VSOCK_PORT}: {e}");
        std::process::exit(1);
    });
    println!("SecretProxyTA: listening on vsock port {VSOCK_PORT}");

    loop {
        match listener.accept() {
            Ok(mut conn) => handle_connection(&mut conn, key_store, whitelist),
            Err(e) => eprintln!("SecretProxyTA: vsock accept error: {e}"),
        }
    }
}

fn handle_connection<S: std::io::Read + std::io::Write>(
    conn: &mut S,
    key_store: &mut KeyStore,
    whitelist: &mut whitelist::Whitelist,
) {
    loop {
        let msg: ClientMessage = match read_message(conn) {
            Ok(m) => m,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    break;
                }
                eprintln!("SecretProxyTA: read error: {e}");
                break;
            }
        };

        println!(
            "SecretProxyTA: received {:?}",
            match &msg {
                ClientMessage::Proxy(r) => format!("Proxy({})", r.endpoint_url),
                ClientMessage::ProvisionKey { slot, .. } => format!("ProvisionKey(slot={slot})"),
                ClientMessage::RemoveKey { slot } => format!("RemoveKey(slot={slot})"),
                ClientMessage::ListSlots => "ListSlots".into(),
                ClientMessage::AddWhitelistEntry { pattern } =>
                    format!("AddWhitelistEntry({pattern})"),
            }
        );

        let response = dispatch(msg, key_store, whitelist);

        if let Err(e) = write_message(conn, &response) {
            eprintln!("SecretProxyTA: write error: {e}");
            break;
        }
    }
}

fn dispatch(
    msg: ClientMessage,
    key_store: &mut KeyStore,
    whitelist: &mut whitelist::Whitelist,
) -> ServerMessage {
    match msg {
        ClientMessage::Proxy(req) => proxy::handle_proxy(req, key_store, whitelist),

        ClientMessage::ProvisionKey {
            slot,
            key,
            provider,
        } => {
            key_store.provision(slot, key, provider);
            ServerMessage::Ok {
                message: format!("key provisioned in slot {slot}"),
            }
        }

        ClientMessage::RemoveKey { slot } => {
            if key_store.remove(slot) {
                ServerMessage::Ok {
                    message: format!("slot {slot} removed"),
                }
            } else {
                ServerMessage::Error {
                    code: 404,
                    message: format!("slot {slot} not found"),
                }
            }
        }

        ClientMessage::ListSlots => ServerMessage::SlotList {
            slots: key_store.list_slots(),
        },

        ClientMessage::AddWhitelistEntry { pattern } => {
            whitelist.add_entry(pattern.clone());
            ServerMessage::Ok {
                message: format!("whitelist entry added: {pattern}"),
            }
        }
    }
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
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return, // No pre-provisioned keys
        Err(e) => {
            eprintln!("SecretProxyTA: failed to read {TEE_KEYS_PATH}: {e}");
            return;
        }
    };

    let keys: std::collections::HashMap<u32, key_store::KeySlot> = match serde_json::from_str(&content) {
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
