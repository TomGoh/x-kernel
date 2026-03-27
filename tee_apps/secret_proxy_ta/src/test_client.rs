mod framing;
mod protocol;

use std::collections::HashMap;
use std::os::unix::net::UnixStream;

use framing::{read_message, write_message};
use protocol::{ClientMessage, HttpMethod, ProxyRequest, ServerMessage};

const SOCKET_PATH: &str = "/tmp/secret_proxy_ta.sock";

fn main() {
    println!("=== SecretProxyTA Test Client (Phase 2) ===\n");

    let skip_network = std::env::var("SKIP_NETWORK_TESTS").unwrap_or_default() == "1";
    let verify_persistence = std::env::var("VERIFY_PERSISTENCE").unwrap_or_default() == "1";

    let mut passed = 0u32;
    let mut failed = 0u32;
    let mut skipped = 0u32;
    let total = if verify_persistence { 10 } else { 11 };

    let mut conn = UnixStream::connect(SOCKET_PATH).unwrap_or_else(|e| {
        eprintln!("FATAL: cannot connect to {SOCKET_PATH}: {e}");
        eprintln!("       Is secret_proxy_ta running?");
        std::process::exit(1);
    });

    // Test 1: ProvisionKey
    run_test("ProvisionKey", &mut passed, &mut failed, || {
        send(&mut conn, &ClientMessage::ProvisionKey {
            slot: 0,
            key: "sk-test-key-abc123".into(),
            provider: "minimax".into(),
        });
        match recv(&mut conn) {
            ServerMessage::Ok { message } => {
                assert!(message.contains("slot 0"), "unexpected: {message}");
                Ok(())
            }
            other => Err(format!("expected Ok, got {other:?}")),
        }
    });

    // Test 2: ListSlots
    run_test("ListSlots", &mut passed, &mut failed, || {
        send(&mut conn, &ClientMessage::ListSlots);
        match recv(&mut conn) {
            ServerMessage::SlotList { slots } => {
                assert!(slots.contains(&0), "slot 0 missing: {slots:?}");
                Ok(())
            }
            other => Err(format!("expected SlotList, got {other:?}")),
        }
    });

    // Test 3: Proxy with valid URL (still uses real HTTP now!)
    run_test("Proxy valid URL (mock target)", &mut passed, &mut failed, || {
        // Use httpbin if network is available, otherwise this will get a transport error
        // which is still a valid "proxy tried" scenario. We'll test with a URL that
        // passes whitelist but may or may not connect.
        send(&mut conn, &ClientMessage::Proxy(ProxyRequest {
            key_id: 0,
            endpoint_url: "https://api.minimax.chat/v1/chat/completions".into(),
            method: HttpMethod::Post,
            headers: HashMap::from([
                ("Content-Type".into(), "application/json".into()),
            ]),
            body: br#"{"model":"abab5.5"}"#.to_vec(),
        }));
        match recv(&mut conn) {
            ServerMessage::ProxyResponse(r) => {
                // Any HTTP response means the proxy forwarded successfully
                println!("    (upstream returned status {})", r.status);
                Ok(())
            }
            ServerMessage::Error { code, message } => {
                // Transport error is acceptable if no network
                if code == 502 {
                    println!("    (transport error — expected if no network: {message})");
                    Ok(())
                } else {
                    Err(format!("unexpected error {code}: {message}"))
                }
            }
            other => Err(format!("expected ProxyResponse or transport error, got {other:?}")),
        }
    });

    // Test 4: Proxy with invalid URL (whitelist rejection)
    run_test("Proxy rejected URL", &mut passed, &mut failed, || {
        send(&mut conn, &ClientMessage::Proxy(ProxyRequest {
            key_id: 0,
            endpoint_url: "https://evil.com/exfiltrate".into(),
            method: HttpMethod::Post,
            headers: HashMap::new(),
            body: vec![],
        }));
        match recv(&mut conn) {
            ServerMessage::Error { code, .. } => {
                assert_eq!(code, 403, "expected 403, got {code}");
                Ok(())
            }
            other => Err(format!("expected Error 403, got {other:?}")),
        }
    });

    // Test 5: Proxy with missing key_id
    run_test("Proxy missing key", &mut passed, &mut failed, || {
        send(&mut conn, &ClientMessage::Proxy(ProxyRequest {
            key_id: 99,
            endpoint_url: "https://api.minimax.chat/v1/chat".into(),
            method: HttpMethod::Get,
            headers: HashMap::new(),
            body: vec![],
        }));
        match recv(&mut conn) {
            ServerMessage::Error { code, .. } => {
                assert_eq!(code, 404, "expected 404, got {code}");
                Ok(())
            }
            other => Err(format!("expected Error 404, got {other:?}")),
        }
    });

    // Test 6: RemoveKey then verify proxy fails
    run_test("RemoveKey + verify", &mut passed, &mut failed, || {
        send(&mut conn, &ClientMessage::RemoveKey { slot: 0 });
        match recv(&mut conn) {
            ServerMessage::Ok { .. } => {}
            other => return Err(format!("remove: expected Ok, got {other:?}")),
        }

        send(&mut conn, &ClientMessage::Proxy(ProxyRequest {
            key_id: 0,
            endpoint_url: "https://api.minimax.chat/v1/chat".into(),
            method: HttpMethod::Post,
            headers: HashMap::new(),
            body: vec![],
        }));
        match recv(&mut conn) {
            ServerMessage::Error { code, .. } => {
                assert_eq!(code, 404, "expected 404 after remove, got {code}");
                Ok(())
            }
            other => Err(format!("proxy after remove: expected Error 404, got {other:?}")),
        }
    });

    // Test 7: AddWhitelistEntry then proxy succeeds
    run_test("AddWhitelistEntry + proxy", &mut passed, &mut failed, || {
        send(&mut conn, &ClientMessage::ProvisionKey {
            slot: 1,
            key: "sk-custom-key".into(),
            provider: "custom".into(),
        });
        match recv(&mut conn) {
            ServerMessage::Ok { .. } => {}
            other => return Err(format!("provision: expected Ok, got {other:?}")),
        }

        send(&mut conn, &ClientMessage::AddWhitelistEntry {
            pattern: "https://custom.llm.api/".into(),
        });
        match recv(&mut conn) {
            ServerMessage::Ok { .. } => {}
            other => return Err(format!("whitelist: expected Ok, got {other:?}")),
        }

        // This will fail with transport error (no such host), which is fine —
        // it proves the whitelist accepted it and the proxy attempted the request
        send(&mut conn, &ClientMessage::Proxy(ProxyRequest {
            key_id: 1,
            endpoint_url: "https://custom.llm.api/v1/generate".into(),
            method: HttpMethod::Post,
            headers: HashMap::new(),
            body: vec![],
        }));
        match recv(&mut conn) {
            ServerMessage::ProxyResponse(_) => Ok(()),
            ServerMessage::Error { code, .. } if code == 502 => {
                // Transport error = whitelist passed, proxy tried to connect
                Ok(())
            }
            other => Err(format!("expected ProxyResponse or 502, got {other:?}")),
        }
    });

    // Test 8: Real HTTP echo via httpbin (network required)
    if skip_network {
        println!("  [Real HTTP echo] ... SKIP (SKIP_NETWORK_TESTS=1)");
        skipped += 1;
    } else {
        run_test("Real HTTP echo (httpbin)", &mut passed, &mut failed, || {
            // Add httpbin to whitelist
            send(&mut conn, &ClientMessage::AddWhitelistEntry {
                pattern: "https://httpbin.org/".into(),
            });
            match recv(&mut conn) {
                ServerMessage::Ok { .. } => {}
                other => return Err(format!("whitelist: expected Ok, got {other:?}")),
            }

            // Provision a test key
            send(&mut conn, &ClientMessage::ProvisionKey {
                slot: 2,
                key: "test-echo-key-12345".into(),
                provider: "httpbin".into(),
            });
            match recv(&mut conn) {
                ServerMessage::Ok { .. } => {}
                other => return Err(format!("provision: expected Ok, got {other:?}")),
            }

            // Proxy POST to httpbin — it echoes back headers
            send(&mut conn, &ClientMessage::Proxy(ProxyRequest {
                key_id: 2,
                endpoint_url: "https://httpbin.org/post".into(),
                method: HttpMethod::Post,
                headers: HashMap::from([
                    ("Content-Type".into(), "application/json".into()),
                ]),
                body: br#"{"test": true}"#.to_vec(),
            }));
            match recv(&mut conn) {
                ServerMessage::ProxyResponse(r) => {
                    assert_eq!(r.status, 200, "httpbin returned {}", r.status);
                    let body: serde_json::Value = serde_json::from_slice(&r.body)
                        .map_err(|e| format!("bad response json: {e}"))?;
                    // httpbin echoes headers in "headers" field
                    let auth = body["headers"]["Authorization"]
                        .as_str()
                        .ok_or("Authorization header not echoed")?;
                    assert_eq!(auth, "Bearer test-echo-key-12345",
                        "wrong auth header: {auth}");
                    println!("    (httpbin confirmed Authorization injection)");
                    Ok(())
                }
                ServerMessage::Error { code, message } => {
                    Err(format!("proxy error {code}: {message}"))
                }
                other => Err(format!("expected ProxyResponse, got {other:?}")),
            }
        });
    }

    // Test 9: Connection error (transport failure)
    if skip_network {
        println!("  [Connection error] ... SKIP (SKIP_NETWORK_TESTS=1)");
        skipped += 1;
    } else {
        run_test("Connection error (502)", &mut passed, &mut failed, || {
            // Add localhost to whitelist for this test
            send(&mut conn, &ClientMessage::AddWhitelistEntry {
                pattern: "https://localhost:1/".into(),
            });
            match recv(&mut conn) {
                ServerMessage::Ok { .. } => {}
                other => return Err(format!("whitelist: expected Ok, got {other:?}")),
            }

            send(&mut conn, &ClientMessage::Proxy(ProxyRequest {
                key_id: 1, // key slot 1 still exists from test 7
                endpoint_url: "https://localhost:1/nothing".into(),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: vec![],
            }));
            match recv(&mut conn) {
                ServerMessage::Error { code, .. } => {
                    assert_eq!(code, 502, "expected 502, got {code}");
                    Ok(())
                }
                other => Err(format!("expected Error 502, got {other:?}")),
            }
        });
    }

    // Test 10/11: Persistence verification (cross-reboot)
    if verify_persistence {
        // VERIFY mode — check that slot 42 survived a QEMU restart
        run_test("Verify persisted key after restart", &mut passed, &mut failed, || {
            send(&mut conn, &ClientMessage::ListSlots);
            match recv(&mut conn) {
                ServerMessage::SlotList { slots } => {
                    assert!(slots.contains(&42), "slot 42 missing after restart! slots: {slots:?}");
                    println!("    (slot 42 survived QEMU restart!)");
                    Ok(())
                }
                other => Err(format!("expected SlotList, got {other:?}")),
            }
        });
    } else {
        // PROVISION mode — plant slot 42 as a persistence marker
        run_test("Persistence marker (provision slot 42)", &mut passed, &mut failed, || {
            send(&mut conn, &ClientMessage::ProvisionKey {
                slot: 42,
                key: "sk-persistence-test".into(),
                provider: "persistence-check".into(),
            });
            match recv(&mut conn) {
                ServerMessage::Ok { .. } => {
                    println!("    (slot 42 provisioned — restart QEMU and run with VERIFY_PERSISTENCE=1)");
                    Ok(())
                }
                other => Err(format!("expected Ok, got {other:?}")),
            }
        });

        // Immediately verify it's in the list
        run_test("Persistence marker listed", &mut passed, &mut failed, || {
            send(&mut conn, &ClientMessage::ListSlots);
            match recv(&mut conn) {
                ServerMessage::SlotList { slots } => {
                    assert!(slots.contains(&42), "slot 42 not in list: {slots:?}");
                    Ok(())
                }
                other => Err(format!("expected SlotList, got {other:?}")),
            }
        });
    }

    // Summary
    println!("\n=== Results: {passed}/{total} passed, {failed} failed, {skipped} skipped ===");
    std::process::exit(if failed > 0 { 1 } else { 0 });
}

fn send(conn: &mut UnixStream, msg: &ClientMessage) {
    write_message(conn, msg).expect("failed to send message");
}

fn recv(conn: &mut UnixStream) -> ServerMessage {
    read_message(conn).expect("failed to receive message")
}

fn run_test(name: &str, passed: &mut u32, failed: &mut u32, f: impl FnOnce() -> Result<(), String>) {
    print!("  [{name}] ... ");
    match f() {
        Ok(()) => {
            println!("PASS");
            *passed += 1;
        }
        Err(e) => {
            println!("FAIL: {e}");
            *failed += 1;
        }
    }
}
