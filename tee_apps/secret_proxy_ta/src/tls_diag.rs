//! TLS environment diagnostic tool for x-kernel.
//!
//! Tests each ring/rustls operation individually to isolate which specific
//! operation causes a crash or panic in the x-kernel environment.  This was
//! created during Phase 3 debugging when rustls panicked due to missing
//! `CNTVCT_EL0` timer access (fixed in x-kernel's `fp.rs`).
//!
//! Gated behind `#[cfg(feature = "vsock-forwarder")]` — not compiled in
//! the default relay mode.
//!
//! # Tested operations
//! 1. `getrandom` syscall (SYS_getrandom)
//! 2. `getauxval(AT_HWCAP)` — ARM hardware capabilities
//! 3. `ring::SystemRandom` — CSPRNG
//! 4. `ring::digest::digest` — SHA-256
//! 5. `ring::aead` — AES-128-GCM encryption
//! 6. `ring::agreement` — X25519 key exchange
//! 7. `ring::agreement` — P-256 ECDH
//! 8. `rustls::ClientConnection::new` — full TLS client init
//! 9. Same on a thread with 2MB stack (tests stack-size related panics)
//! 10-11. Tests with/without certificate verification

/// Run all TLS diagnostic tests, printing results to stderr.
/// Each test is wrapped in `catch_unwind` so a single failure doesn't
/// prevent subsequent tests from running.
pub fn run_diagnostics() {
    eprintln!("=== TLS Diagnostics ===");

    // Test 1: getrandom syscall
    eprintln!("[diag 1] getrandom syscall...");
    let mut buf = [0u8; 32];
    let ret = unsafe {
        libc::syscall(libc::SYS_getrandom, buf.as_mut_ptr(), buf.len(), 0u32)
    };
    eprintln!("[diag 1] OK: returned {ret}, bytes: {:02x?}", &buf[..8]);

    // Test 2: getauxval
    eprintln!("[diag 2] getauxval(AT_HWCAP)...");
    let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) };
    eprintln!("[diag 2] OK: AT_HWCAP = 0x{hwcap:x}");

    // Test 3: ring SystemRandom
    eprintln!("[diag 3] ring::SystemRandom...");
    run_catching("[diag 3]", || {
        use ring::rand::{SecureRandom, SystemRandom};
        let rng = SystemRandom::new();
        let mut buf = [0u8; 32];
        rng.fill(&mut buf).map_err(|e| format!("{e:?}"))?;
        eprintln!("  random bytes: {:02x?}", &buf[..8]);
        Ok(())
    });

    // Test 4: ring SHA-256 digest
    eprintln!("[diag 4] ring::digest (SHA-256)...");
    run_catching("[diag 4]", || {
        let result = ring::digest::digest(&ring::digest::SHA256, b"hello world");
        eprintln!("  SHA-256: {:02x?}", &result.as_ref()[..8]);
        Ok(())
    });

    // Test 5: ring HMAC
    eprintln!("[diag 5] ring::hmac...");
    run_catching("[diag 5]", || {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"test-key");
        let tag = ring::hmac::sign(&key, b"hello");
        eprintln!("  HMAC-SHA256: {:02x?}", &tag.as_ref()[..8]);
        Ok(())
    });

    // Test 6: ring X25519 key agreement (ephemeral key gen)
    eprintln!("[diag 6] ring::agreement X25519 keygen...");
    run_catching("[diag 6]", || {
        use ring::rand::SystemRandom;
        let rng = SystemRandom::new();
        let private_key = ring::agreement::EphemeralPrivateKey::generate(
            &ring::agreement::X25519, &rng
        ).map_err(|e| format!("{e:?}"))?;
        let public_key = private_key.compute_public_key().map_err(|e| format!("{e:?}"))?;
        eprintln!("  X25519 pubkey: {:02x?}", &public_key.as_ref()[..8]);
        Ok(())
    });

    // Test 7: ring P-256 key agreement (ephemeral key gen)
    eprintln!("[diag 7] ring::agreement ECDH_P256 keygen...");
    run_catching("[diag 7]", || {
        use ring::rand::SystemRandom;
        let rng = SystemRandom::new();
        let private_key = ring::agreement::EphemeralPrivateKey::generate(
            &ring::agreement::ECDH_P256, &rng
        ).map_err(|e| format!("{e:?}"))?;
        let public_key = private_key.compute_public_key().map_err(|e| format!("{e:?}"))?;
        eprintln!("  P-256 pubkey: {:02x?}", &public_key.as_ref()[..8]);
        Ok(())
    });

    // Test 8: ring AES-GCM (256-bit)
    eprintln!("[diag 8] ring::aead AES-256-GCM...");
    run_catching("[diag 8]", || {
        use ring::aead;
        let key_bytes = [0u8; 32];
        let unbound_key = aead::UnboundKey::new(&aead::AES_256_GCM, &key_bytes)
            .map_err(|e| format!("{e:?}"))?;
        let key = aead::LessSafeKey::new(unbound_key);
        let nonce = aead::Nonce::assume_unique_for_key([0u8; 12]);
        let mut data = b"hello world".to_vec();
        key.seal_in_place_append_tag(nonce, aead::Aad::empty(), &mut data)
            .map_err(|e| format!("{e:?}"))?;
        eprintln!("  AES-256-GCM encrypted: {:02x?}", &data[..8]);
        Ok(())
    });

    // Test 9: rustls ClientConfig
    eprintln!("[diag 9] rustls ClientConfig::builder...");
    run_catching("[diag 9]", || {
        let root_store = rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned()
        );
        let _config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        eprintln!("  ClientConfig OK");
        Ok(())
    });

    // Test 10: SystemTime (TLS needs time for cert validation)
    eprintln!("[diag 10] std::time::SystemTime...");
    run_catching("[diag 10]", || {
        let now = std::time::SystemTime::now();
        let since_epoch = now.duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| format!("{e}"))?;
        eprintln!("  SystemTime: {} secs since epoch", since_epoch.as_secs());
        Ok(())
    });

    // Test 11: Large allocation (rustls cert store is big)
    eprintln!("[diag 11] large allocation (1MB)...");
    run_catching("[diag 11]", || {
        let v: Vec<u8> = vec![0xAA; 1024 * 1024];
        eprintln!("  allocated 1MB, first byte: 0x{:02x}", v[0]);
        Ok(())
    });

    // Test 11b: simple thread test
    eprintln!("[diag 11b] simple thread spawn test...");
    match std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            eprintln!("  [diag 11b] hello from thread (2MB stack)");
        }) {
        Ok(h) => { let _ = h.join(); eprintln!("[diag 11b] OK"); }
        Err(e) => eprintln!("[diag 11b] thread spawn failed: {e}"),
    }

    // Test 11c: ClientConnection on main thread (directly, no thread)
    eprintln!("[diag 11c] ClientConnection::new on MAIN thread (no extra thread)...");
    run_catching("[diag 11c]", || {
        use std::sync::Arc;
        use rustls::pki_types::ServerName;
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        let server_name = ServerName::try_from("example.com".to_string())
            .map_err(|e| format!("{e}"))?;
        eprintln!("  [diag 11c] calling ClientConnection::new...");
        let _conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("{e}"))?;
        eprintln!("  [diag 11c] ClientConnection OK!");
        Ok(())
    });

    // Test 12: rustls ClientConnection in a thread with large stack (2MB)
    eprintln!("[diag 12] ClientConnection::new in thread with 2MB stack...");
    let handle = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024) // 2 MB stack
        .spawn(|| {
            run_catching("[diag 12]", || {
                use std::sync::Arc;
                use rustls::pki_types::ServerName;
                let config = rustls::ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoVerifier))
                    .with_no_client_auth();
                let server_name = ServerName::try_from("example.com".to_string())
                    .map_err(|e| format!("{e}"))?;
                let _conn = rustls::ClientConnection::new(Arc::new(config), server_name)
                    .map_err(|e| format!("{e}"))?;
                eprintln!("  ClientConnection OK (in 2MB thread)");
                Ok(())
            });
        });
    match handle {
        Ok(h) => { let _ = h.join(); }
        Err(e) => eprintln!("[diag 12] thread spawn failed: {e}"),
    }

    // Test 13: original test (main thread, default stack)
    eprintln!("[diag 13] ClientConnection::new on main thread (default stack)...");
    run_catching("[diag 13]", || {
        use std::sync::Arc;
        use rustls::pki_types::ServerName;

        // Use dangerous config that skips cert verification
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();

        let server_name = ServerName::try_from("example.com".to_string())
            .map_err(|e| format!("{e}"))?;
        eprintln!("  creating ClientConnection (no cert verification)...");
        let _conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("{e}"))?;
        eprintln!("  ClientConnection OK (no verify)");
        Ok(())
    });

    // Test 14: rustls with real root store
    eprintln!("[diag 14] ClientConnection::new with webpki roots (main thread)...");
    run_catching("[diag 14]", || {
        use std::sync::Arc;
        use rustls::pki_types::ServerName;
        let root_store = rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned()
        );
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from("example.com".to_string())
            .map_err(|e| format!("{e}"))?;
        eprintln!("  creating ClientConnection (with webpki roots)...");
        let _conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("{e}"))?;
        eprintln!("  ClientConnection OK");
        Ok(())
    });

    eprintln!("=== TLS Diagnostics Complete ===");
}

// Dummy cert verifier that accepts everything (for diagnostic only)
#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

fn run_catching(label: &str, f: impl FnOnce() -> Result<(), String>) {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => eprintln!("{label} OK"),
        Ok(Err(e)) => eprintln!("{label} ERROR: {e}"),
        Err(panic) => {
            let msg = if let Some(s) = panic.downcast_ref::<&str>() { s.to_string() }
                else if let Some(s) = panic.downcast_ref::<String>() { s.clone() }
                else { "unknown".into() };
            eprintln!("{label} PANIC: {msg}");
        }
    }
}
