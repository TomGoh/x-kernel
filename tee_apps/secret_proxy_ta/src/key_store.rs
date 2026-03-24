use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySlot {
    pub key: String,
    pub provider: String,
}

pub trait Persistence {
    fn save(&self, slots: &HashMap<u32, KeySlot>) -> io::Result<()>;
    fn load(&self) -> io::Result<HashMap<u32, KeySlot>>;
}

pub struct FilePersistence {
    path: PathBuf,
}

impl FilePersistence {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn from_env_or_default() -> Self {
        let path = std::env::var("SECRET_PROXY_KEYS_PATH")
            .unwrap_or_else(|_| "/tmp/secret_proxy_ta_keys.json".into());
        Self::new(PathBuf::from(path))
    }
}

impl Persistence for FilePersistence {
    fn save(&self, slots: &HashMap<u32, KeySlot>) -> io::Result<()> {
        let json = serde_json::to_string_pretty(slots)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let tmp_path = self.path.with_extension("tmp");
        std::fs::write(&tmp_path, &json)?;
        std::fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    fn load(&self) -> io::Result<HashMap<u32, KeySlot>> {
        match std::fs::read_to_string(&self.path) {
            Ok(contents) => serde_json::from_str(&contents)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HashMap::new()),
            Err(e) => Err(e),
        }
    }
}

pub struct KeyStore {
    slots: HashMap<u32, KeySlot>,
    persistence: Option<Box<dyn Persistence>>,
}

impl KeyStore {
    pub fn new() -> Self {
        Self {
            slots: HashMap::new(),
            persistence: None,
        }
    }

    pub fn with_persistence(persistence: Box<dyn Persistence>) -> Self {
        let slots = persistence.load().unwrap_or_else(|e| {
            eprintln!("KeyStore: failed to load persisted keys: {e}");
            HashMap::new()
        });
        if !slots.is_empty() {
            println!("KeyStore: loaded {} key slot(s) from storage", slots.len());
        }
        Self {
            slots,
            persistence: Some(persistence),
        }
    }

    pub fn provision(&mut self, slot: u32, key: String, provider: String) {
        self.slots.insert(slot, KeySlot { key, provider });
        self.save();
    }

    pub fn get(&self, slot: u32) -> Option<&KeySlot> {
        self.slots.get(&slot)
    }

    pub fn remove(&mut self, slot: u32) -> bool {
        let removed = self.slots.remove(&slot).is_some();
        if removed {
            self.save();
        }
        removed
    }

    pub fn list_slots(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self.slots.keys().copied().collect();
        ids.sort();
        ids
    }

    fn save(&self) {
        if let Some(ref p) = self.persistence {
            if let Err(e) = p.save(&self.slots) {
                eprintln!("KeyStore: failed to persist keys: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn provision_and_get() {
        let mut ks = KeyStore::new();
        ks.provision(0, "sk-abc".into(), "minimax".into());
        let slot = ks.get(0).unwrap();
        assert_eq!(slot.key, "sk-abc");
        assert_eq!(slot.provider, "minimax");
    }

    #[test]
    fn get_missing_returns_none() {
        let ks = KeyStore::new();
        assert!(ks.get(99).is_none());
    }

    #[test]
    fn remove_existing() {
        let mut ks = KeyStore::new();
        ks.provision(1, "key".into(), "p".into());
        assert!(ks.remove(1));
        assert!(ks.get(1).is_none());
    }

    #[test]
    fn remove_missing_returns_false() {
        let mut ks = KeyStore::new();
        assert!(!ks.remove(42));
    }

    #[test]
    fn list_slots_sorted() {
        let mut ks = KeyStore::new();
        ks.provision(3, "a".into(), "p".into());
        ks.provision(1, "b".into(), "p".into());
        ks.provision(5, "c".into(), "p".into());
        assert_eq!(ks.list_slots(), vec![1, 3, 5]);
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("test_keystore_{name}_{}.json", std::process::id()))
    }

    #[test]
    fn file_persistence_roundtrip() {
        let path = temp_path("roundtrip");
        let _cleanup = scopeguard(path.clone());

        let fp = FilePersistence::new(path.clone());
        let mut slots = HashMap::new();
        slots.insert(0, KeySlot { key: "sk-abc".into(), provider: "minimax".into() });
        slots.insert(1, KeySlot { key: "sk-xyz".into(), provider: "kimi".into() });
        fp.save(&slots).unwrap();

        let fp2 = FilePersistence::new(path);
        let loaded = fp2.load().unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[&0].key, "sk-abc");
        assert_eq!(loaded[&1].provider, "kimi");
    }

    #[test]
    fn file_persistence_missing_file() {
        let path = temp_path("missing");
        let fp = FilePersistence::new(path);
        let loaded = fp.load().unwrap();
        assert!(loaded.is_empty());
    }

    #[test]
    fn save_on_provision() {
        let path = temp_path("provision");
        let _cleanup = scopeguard(path.clone());

        let fp = Box::new(FilePersistence::new(path.clone()));
        let mut ks = KeyStore::with_persistence(fp);
        ks.provision(0, "sk-test".into(), "test".into());

        assert!(path.exists());
        let contents = fs::read_to_string(&path).unwrap();
        let loaded: HashMap<u32, KeySlot> = serde_json::from_str(&contents).unwrap();
        assert_eq!(loaded[&0].key, "sk-test");
    }

    // Helper to clean up temp files after test
    fn scopeguard(path: PathBuf) -> impl Drop {
        struct Guard(PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
                let _ = std::fs::remove_file(self.0.with_extension("tmp"));
            }
        }
        Guard(path)
    }
}
