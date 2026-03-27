//! TEE Trusted Storage backend for key persistence.
//!
//! Uses the GP TEE Persistent Storage API (via rust-libutee) to store keys
//! inside the TEE's encrypted storage. Data survives QEMU reboots because
//! the TEE storage is backed by a persistent disk image (ext4).
//!
//! The entire key map is serialized as a single JSON blob into one persistent
//! object named "secret_proxy_keys".

use crate::key_store::{KeySlot, Persistence};
use std::collections::HashMap;
use std::io;

const OBJECT_ID: &str = "secret_proxy_keys";
const MAX_DATA_SIZE: usize = 64 * 1024; // 64 KB — generous for key metadata

// ---------------------------------------------------------------------------
// TeeStorageOps trait — abstracts TEE FFI for testability
// ---------------------------------------------------------------------------

trait TeeStorageOps {
    /// Create (or overwrite) a persistent object with the given id and data.
    fn create_object(&self, id: &str, data: &[u8]) -> io::Result<()>;

    /// Read a persistent object by id. Returns `Ok(None)` if the object does
    /// not exist (first boot), `Ok(Some(bytes))` on success.
    fn read_object(&self, id: &str) -> io::Result<Option<Vec<u8>>>;
}

// ---------------------------------------------------------------------------
// RealTeeStorage — calls rust-libutee FFI (only available with "tee" feature)
// ---------------------------------------------------------------------------

#[cfg(feature = "tee")]
struct RealTeeStorage;

#[cfg(feature = "tee")]
impl TeeStorageOps for RealTeeStorage {
    fn create_object(&self, id: &str, data: &[u8]) -> io::Result<()> {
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
                core::ptr::null_mut(), // no crypto attributes — pure data object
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

        // Data already written via initial_data; close the handle.
        unsafe { TEE_CloseObject(object) };
        Ok(())
    }

    fn read_object(&self, id: &str) -> io::Result<Option<Vec<u8>>> {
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
}

// ---------------------------------------------------------------------------
// TeePersistence — public type implementing the Persistence trait
// ---------------------------------------------------------------------------

pub struct TeePersistence {
    ops: Box<dyn TeeStorageOps>,
}

impl TeePersistence {
    /// Create a `TeePersistence` backed by real TEE Trusted Storage FFI.
    /// Only available when the `tee` feature is enabled.
    #[cfg(feature = "tee")]
    pub fn new() -> Self {
        Self {
            ops: Box::new(RealTeeStorage),
        }
    }

    #[cfg(test)]
    fn with_ops(ops: Box<dyn TeeStorageOps>) -> Self {
        Self { ops }
    }
}

impl Persistence for TeePersistence {
    fn save(&self, slots: &HashMap<u32, KeySlot>) -> io::Result<()> {
        let json = serde_json::to_string(slots)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.ops.create_object(OBJECT_ID, json.as_bytes())
    }

    fn load(&self) -> io::Result<HashMap<u32, KeySlot>> {
        match self.ops.read_object(OBJECT_ID)? {
            None => Ok(HashMap::new()),
            Some(bytes) => {
                let json = String::from_utf8(bytes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                serde_json::from_str(&json)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests — mock-based, run on host without TEE kernel
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// In-memory mock that simulates TEE persistent storage.
    struct MockTeeStorage {
        store: RefCell<HashMap<String, Vec<u8>>>,
    }

    impl MockTeeStorage {
        fn new() -> Self {
            Self {
                store: RefCell::new(HashMap::new()),
            }
        }
    }

    impl TeeStorageOps for MockTeeStorage {
        fn create_object(&self, id: &str, data: &[u8]) -> io::Result<()> {
            self.store
                .borrow_mut()
                .insert(id.to_string(), data.to_vec());
            Ok(())
        }

        fn read_object(&self, id: &str) -> io::Result<Option<Vec<u8>>> {
            Ok(self.store.borrow().get(id).cloned())
        }
    }

    /// Mock that returns corrupted (non-JSON) data.
    struct CorruptedMockStorage;

    impl TeeStorageOps for CorruptedMockStorage {
        fn create_object(&self, _id: &str, _data: &[u8]) -> io::Result<()> {
            Ok(())
        }

        fn read_object(&self, _id: &str) -> io::Result<Option<Vec<u8>>> {
            Ok(Some(b"this is not valid json!!!".to_vec()))
        }
    }

    fn make_persistence() -> TeePersistence {
        TeePersistence::with_ops(Box::new(MockTeeStorage::new()))
    }

    #[test]
    fn save_and_load_roundtrip() {
        let tp = make_persistence();
        let mut slots = HashMap::new();
        slots.insert(
            0,
            KeySlot {
                key: "sk-abc".into(),
                provider: "minimax".into(),
            },
        );
        slots.insert(
            1,
            KeySlot {
                key: "sk-xyz".into(),
                provider: "kimi".into(),
            },
        );

        tp.save(&slots).unwrap();
        let loaded = tp.load().unwrap();

        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[&0].key, "sk-abc");
        assert_eq!(loaded[&1].provider, "kimi");
    }

    #[test]
    fn load_empty_returns_empty_map() {
        let tp = make_persistence();
        let loaded = tp.load().unwrap();
        assert!(loaded.is_empty());
    }

    #[test]
    fn save_overwrites_previous() {
        let tp = make_persistence();

        let mut first = HashMap::new();
        first.insert(
            0,
            KeySlot {
                key: "old-key".into(),
                provider: "old".into(),
            },
        );
        tp.save(&first).unwrap();

        let mut second = HashMap::new();
        second.insert(
            5,
            KeySlot {
                key: "new-key".into(),
                provider: "new".into(),
            },
        );
        tp.save(&second).unwrap();

        let loaded = tp.load().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded.get(&0).is_none());
        assert_eq!(loaded[&5].key, "new-key");
    }

    #[test]
    fn save_empty_map() {
        let tp = make_persistence();

        // Save a non-empty map first
        let mut slots = HashMap::new();
        slots.insert(
            0,
            KeySlot {
                key: "k".into(),
                provider: "p".into(),
            },
        );
        tp.save(&slots).unwrap();

        // Now save empty
        tp.save(&HashMap::new()).unwrap();
        let loaded = tp.load().unwrap();
        assert!(loaded.is_empty());
    }

    #[test]
    fn load_corrupted_data_returns_error() {
        let tp = TeePersistence::with_ops(Box::new(CorruptedMockStorage));
        let result = tp.load();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
