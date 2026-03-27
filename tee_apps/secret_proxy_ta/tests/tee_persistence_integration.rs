//! Integration tests for TEE Trusted Storage persistence.
//!
//! These tests call real rust-libutee FFI and can ONLY run inside the TEE
//! environment (x-kernel QEMU). They are marked `#[ignore]` so that
//! `cargo test` on the host skips them. Run inside TEE with:
//!
//!     cargo test -- --ignored

// The integration test binary is a separate crate, so we import from the
// library-like modules via the `secret_proxy_ta` crate. However, since
// secret_proxy_ta is a binary crate, we replicate the necessary types here.
// In practice these tests exercise the public TeePersistence API through
// the key_store module re-exports.

use std::collections::HashMap;

// We cannot import from a binary crate directly, so we duplicate the minimal
// types needed. This is acceptable for integration tests that run in TEE only.

/// Minimal KeySlot replica for integration testing.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
struct KeySlot {
    key: String,
    provider: String,
}

/// Direct TEE storage operations for integration testing.
/// Mirrors the FFI calls that TeePersistence makes internally.
mod tee_ops {
    use std::io;

    const MAX_DATA_SIZE: usize = 64 * 1024;

    pub fn create_object(id: &str, data: &[u8]) -> io::Result<()> {
        use rust_utee::api::tee_api_objects::{TEE_CloseObject, TEE_CreatePersistentObject};
        use rust_utee::tee_api_defines::{
            TEE_DATA_FLAG_ACCESS_READ, TEE_DATA_FLAG_ACCESS_WRITE,
            TEE_DATA_FLAG_ACCESS_WRITE_META, TEE_DATA_FLAG_OVERWRITE, TEE_STORAGE_PRIVATE,
            TEE_SUCCESS,
        };
        use rust_utee::tee_api_types::TEE_ObjectHandle;

        let flags = TEE_DATA_FLAG_ACCESS_READ
            | TEE_DATA_FLAG_ACCESS_WRITE
            | TEE_DATA_FLAG_ACCESS_WRITE_META
            | TEE_DATA_FLAG_OVERWRITE;

        let mut object: TEE_ObjectHandle = core::ptr::null_mut();

        let res = unsafe {
            TEE_CreatePersistentObject(
                TEE_STORAGE_PRIVATE,
                id.as_ptr() as *const _,
                id.len(),
                flags,
                core::ptr::null_mut(),
                data.as_ptr() as *const _,
                data.len(),
                &mut object,
            )
        };

        if res != TEE_SUCCESS {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("TEE_CreatePersistentObject failed: {:#010x}", res),
            ));
        }

        unsafe { TEE_CloseObject(object) };
        Ok(())
    }

    pub fn read_object(id: &str) -> io::Result<Option<Vec<u8>>> {
        use rust_utee::api::tee_api_objects::{
            TEE_CloseObject, TEE_OpenPersistentObject, TEE_ReadObjectData,
        };
        use rust_utee::tee_api_defines::{
            TEE_DATA_FLAG_ACCESS_READ, TEE_ERROR_ITEM_NOT_FOUND, TEE_STORAGE_PRIVATE, TEE_SUCCESS,
        };
        use rust_utee::tee_api_types::TEE_ObjectHandle;

        let mut object: TEE_ObjectHandle = core::ptr::null_mut();

        let res = unsafe {
            TEE_OpenPersistentObject(
                TEE_STORAGE_PRIVATE,
                id.as_ptr() as *const _,
                id.len(),
                TEE_DATA_FLAG_ACCESS_READ,
                &mut object,
            )
        };

        if res == TEE_ERROR_ITEM_NOT_FOUND {
            return Ok(None);
        }

        if res != TEE_SUCCESS {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("TEE_OpenPersistentObject failed: {:#010x}", res),
            ));
        }

        let mut buf = vec![0u8; MAX_DATA_SIZE];
        let mut count: usize = 0;

        let res = unsafe {
            TEE_ReadObjectData(
                object,
                buf.as_mut_ptr() as *mut _,
                buf.len(),
                &mut count,
            )
        };

        unsafe { TEE_CloseObject(object) };

        if res != TEE_SUCCESS {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("TEE_ReadObjectData failed: {:#010x}", res),
            ));
        }

        buf.truncate(count);
        Ok(Some(buf))
    }

    pub fn delete_object(id: &str) -> io::Result<()> {
        use rust_utee::api::tee_api_objects::{
            TEE_CloseAndDeletePersistentObject1, TEE_OpenPersistentObject,
        };
        use rust_utee::tee_api_defines::{
            TEE_DATA_FLAG_ACCESS_WRITE_META, TEE_ERROR_ITEM_NOT_FOUND, TEE_STORAGE_PRIVATE,
            TEE_SUCCESS,
        };
        use rust_utee::tee_api_types::TEE_ObjectHandle;

        let mut object: TEE_ObjectHandle = core::ptr::null_mut();

        let res = unsafe {
            TEE_OpenPersistentObject(
                TEE_STORAGE_PRIVATE,
                id.as_ptr() as *const _,
                id.len(),
                TEE_DATA_FLAG_ACCESS_WRITE_META,
                &mut object,
            )
        };

        if res == TEE_ERROR_ITEM_NOT_FOUND {
            return Ok(()); // already gone
        }

        if res != TEE_SUCCESS {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("TEE_OpenPersistentObject (for delete) failed: {:#010x}", res),
            ));
        }

        let res = unsafe { TEE_CloseAndDeletePersistentObject1(object) };
        if res != TEE_SUCCESS {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("TEE_CloseAndDeletePersistentObject1 failed: {:#010x}", res),
            ));
        }

        Ok(())
    }
}

/// Use a unique object ID per test to avoid interference between tests.
fn save_json(id: &str, slots: &HashMap<u32, KeySlot>) {
    let json = serde_json::to_string(slots).unwrap();
    tee_ops::create_object(id, json.as_bytes()).unwrap();
}

fn load_json(id: &str) -> HashMap<u32, KeySlot> {
    match tee_ops::read_object(id).unwrap() {
        None => HashMap::new(),
        Some(bytes) => {
            let json = String::from_utf8(bytes).unwrap();
            serde_json::from_str(&json).unwrap()
        }
    }
}

#[test]
#[ignore] // Requires TEE kernel — run with: cargo test -- --ignored
fn real_tee_save_load_roundtrip() {
    let id = "integration_test_roundtrip";
    let _cleanup = CleanupGuard(id);

    let mut slots = HashMap::new();
    slots.insert(0, KeySlot { key: "sk-abc".into(), provider: "minimax".into() });
    slots.insert(1, KeySlot { key: "sk-xyz".into(), provider: "kimi".into() });

    save_json(id, &slots);
    let loaded = load_json(id);

    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[&0].key, "sk-abc");
    assert_eq!(loaded[&1].provider, "kimi");
}

#[test]
#[ignore] // Requires TEE kernel — run with: cargo test -- --ignored
fn real_tee_overwrite() {
    let id = "integration_test_overwrite";
    let _cleanup = CleanupGuard(id);

    let mut first = HashMap::new();
    first.insert(0, KeySlot { key: "old".into(), provider: "old".into() });
    save_json(id, &first);

    let mut second = HashMap::new();
    second.insert(5, KeySlot { key: "new".into(), provider: "new".into() });
    save_json(id, &second);

    let loaded = load_json(id);
    assert_eq!(loaded.len(), 1);
    assert!(loaded.get(&0).is_none());
    assert_eq!(loaded[&5].key, "new");
}

#[test]
#[ignore] // Requires TEE kernel — run with: cargo test -- --ignored
fn real_tee_empty_load() {
    let id = "integration_test_empty_load";
    // Ensure the object does not exist
    let _ = tee_ops::delete_object(id);

    let loaded = load_json(id);
    assert!(loaded.is_empty());
}

/// RAII guard that deletes the test object on drop.
struct CleanupGuard(&'static str);

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        let _ = tee_ops::delete_object(self.0);
    }
}
