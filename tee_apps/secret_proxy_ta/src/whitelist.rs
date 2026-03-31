use std::io;
use std::path::PathBuf;

const DEFAULT_ENTRIES: &[&str] = &[
    "https://api.minimax.chat/",
    "https://api.minimaxi.com/",
    "https://api.minimax.io/",
    "https://api.moonshot.cn/",
];

pub trait WhitelistPersistence {
    fn save(&self, entries: &[String]) -> io::Result<()>;
    fn load(&self) -> io::Result<Vec<String>>;
}

pub struct FileWhitelistPersistence {
    path: PathBuf,
}

impl FileWhitelistPersistence {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn from_env_or_default() -> Self {
        let path = std::env::var("SECRET_PROXY_WHITELIST_PATH")
            .unwrap_or_else(|_| "/tmp/secret_proxy_ta_whitelist.json".into());
        Self::new(PathBuf::from(path))
    }
}

impl WhitelistPersistence for FileWhitelistPersistence {
    fn save(&self, entries: &[String]) -> io::Result<()> {
        let json = serde_json::to_string_pretty(entries)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let tmp_path = self.path.with_extension("tmp");
        std::fs::write(&tmp_path, &json)?;
        std::fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    fn load(&self) -> io::Result<Vec<String>> {
        match std::fs::read_to_string(&self.path) {
            Ok(contents) => serde_json::from_str(&contents)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

pub struct Whitelist {
    entries: Vec<String>,
    persistence: Option<Box<dyn WhitelistPersistence>>,
}

impl Whitelist {
    pub fn with_defaults() -> Self {
        Self {
            entries: DEFAULT_ENTRIES.iter().map(|s| s.to_string()).collect(),
            persistence: None,
        }
    }

    pub fn with_persistence(persistence: Box<dyn WhitelistPersistence>) -> Self {
        let loaded = persistence.load().unwrap_or_else(|e| {
            eprintln!("Whitelist: failed to load persisted entries: {e}");
            Vec::new()
        });

        // Merge defaults + loaded, deduplicated
        let mut entries: Vec<String> = DEFAULT_ENTRIES.iter().map(|s| s.to_string()).collect();
        for entry in loaded {
            if !entries.contains(&entry) {
                entries.push(entry);
            }
        }

        if entries.len() > DEFAULT_ENTRIES.len() {
            println!(
                "Whitelist: loaded {} custom entries from storage",
                entries.len() - DEFAULT_ENTRIES.len()
            );
        }

        Self {
            entries,
            persistence: Some(persistence),
        }
    }

    pub fn is_allowed(&self, url: &str) -> bool {
        self.entries.iter().any(|prefix| url.starts_with(prefix))
    }

    pub fn add_entry(&mut self, pattern: String) {
        if !self.entries.contains(&pattern) {
            self.entries.push(pattern);
            self.save();
        }
    }

    fn save(&self) {
        if let Some(ref p) = self.persistence {
            // Only persist non-default entries
            let custom: Vec<String> = self
                .entries
                .iter()
                .filter(|e| !DEFAULT_ENTRIES.contains(&e.as_str()))
                .cloned()
                .collect();
            if let Err(e) = p.save(&custom) {
                eprintln!("Whitelist: failed to persist entries: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_default_entries() {
        let wl = Whitelist::with_defaults();
        assert!(wl.is_allowed("https://api.minimax.chat/v1/chat/completions"));
        assert!(wl.is_allowed("https://api.moonshot.cn/v1/models"));
    }

    #[test]
    fn rejects_unknown_urls() {
        let wl = Whitelist::with_defaults();
        assert!(!wl.is_allowed("https://evil.com/steal"));
        assert!(!wl.is_allowed("http://api.minimax.chat/insecure"));
    }

    #[test]
    fn dynamic_entry() {
        let mut wl = Whitelist::with_defaults();
        assert!(!wl.is_allowed("https://custom.api.io/v1"));
        wl.add_entry("https://custom.api.io/".into());
        assert!(wl.is_allowed("https://custom.api.io/v1"));
    }

    #[test]
    fn no_duplicate_entries() {
        let mut wl = Whitelist::with_defaults();
        let before = wl.entries.len();
        wl.add_entry("https://api.minimax.chat/".into());
        assert_eq!(wl.entries.len(), before);
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("test_whitelist_{name}_{}.json", std::process::id()))
    }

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

    #[test]
    fn whitelist_persistence_roundtrip() {
        let path = temp_path("roundtrip");
        let _cleanup = scopeguard(path.clone());

        let fp = FileWhitelistPersistence::new(path.clone());
        let entries = vec!["https://custom.api.io/".into(), "https://other.api/".into()];
        fp.save(&entries).unwrap();

        let fp2 = FileWhitelistPersistence::new(path);
        let loaded = fp2.load().unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.contains(&"https://custom.api.io/".to_string()));
    }

    #[test]
    fn whitelist_merge_with_defaults() {
        let path = temp_path("merge");
        let _cleanup = scopeguard(path.clone());

        // Pre-save a custom entry
        let fp = FileWhitelistPersistence::new(path.clone());
        fp.save(&["https://custom.api.io/".into()]).unwrap();

        // Load with persistence — should merge defaults + custom
        let fp2 = Box::new(FileWhitelistPersistence::new(path));
        let wl = Whitelist::with_persistence(fp2);

        // Has defaults
        assert!(wl.is_allowed("https://api.minimax.chat/v1"));
        assert!(wl.is_allowed("https://api.moonshot.cn/v1"));
        // Has loaded custom
        assert!(wl.is_allowed("https://custom.api.io/v1"));
        // Total = 2 defaults + 1 custom
        assert_eq!(wl.entries.len(), 3);
    }
}
