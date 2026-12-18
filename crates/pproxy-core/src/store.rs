use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config::{CONFIG_SCHEMA_VERSION, Config};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("读取配置文件失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("配置文件格式错误: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("配置文件不支持的版本: {0}")]
    UnsupportedVersion(u32),
}

/// JSON file backed configuration store with atomic writes.
///
/// Writes go to a sibling file and are renamed into place so a crash or power
/// loss never leaves a half-written `config.json`.
pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load the configuration. Returns `Ok(None)` when the file does not exist
    /// yet; corrupt files are reported instead of being silently discarded.
    pub fn load(&self) -> Result<Option<Config>, StoreError> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        // Notepad, PowerShell and other Windows editors commonly write a
        // UTF-8 BOM; accept it instead of reporting a parse error.
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let mut config: Config = serde_json::from_str(text)?;
        if config.schema_version > CONFIG_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedVersion(config.schema_version));
        }
        if config.schema_version == 0 {
            config.schema_version = CONFIG_SCHEMA_VERSION;
        }
        Ok(Some(config))
    }

    /// Persist the configuration atomically.
    pub fn save(&self, config: &Config) -> Result<(), StoreError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(config)?;
        let tmp_path = self.path.with_extension("json.new");
        {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyProfile;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "pproxy-core-test-{tag}-{}-{}",
                std::process::id(),
                crate::now_unix_ms()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn missing_file_is_none() {
        let dir = TempDir::new("missing");
        let store = ConfigStore::new(dir.0.join("nested").join("config.json"));
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn save_and_load_roundtrip_creates_parent_dirs() {
        let dir = TempDir::new("roundtrip");
        let store = ConfigStore::new(dir.0.join("nested").join("config.json"));
        let mut cfg = Config::default();
        let id = cfg
            .add_profile(ProxyProfile::new(
                "本地代理",
                crate::ProxyProtocol::Socks5,
                "127.0.0.1",
                7890,
                "",
                "",
            ))
            .unwrap();
        cfg.upsert_rule("demo.exe", &id, true).unwrap();
        cfg.settings.remote_dns = false;
        store.save(&cfg).unwrap();

        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded, cfg);
        // No stray .new file left behind.
        assert!(!dir.0.join("nested").join("config.json.new").exists());
    }

    #[test]
    fn corrupt_file_is_reported() {
        let dir = TempDir::new("corrupt");
        let path = dir.0.join("config.json");
        fs::write(&path, "{ not valid json").unwrap();
        let store = ConfigStore::new(path);
        assert!(matches!(store.load(), Err(StoreError::Parse(_))));
    }

    #[test]
    fn future_schema_version_is_rejected() {
        let dir = TempDir::new("future");
        let path = dir.0.join("config.json");
        fs::write(&path, r#"{ "schema_version": 999 }"#).unwrap();
        let store = ConfigStore::new(path);
        assert!(matches!(
            store.load(),
            Err(StoreError::UnsupportedVersion(999))
        ));
    }

    #[test]
    fn utf8_bom_is_accepted() {
        let dir = TempDir::new("bom");
        let path = dir.0.join("config.json");
        fs::write(&path, "\u{feff}{\"schema_version\": 1, \"profiles\": []}").unwrap();
        let store = ConfigStore::new(path);
        let cfg = store.load().unwrap().unwrap();
        assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
    }

    #[test]
    fn zero_schema_version_is_upgraded_on_load() {
        let dir = TempDir::new("upgrade");
        let path = dir.0.join("config.json");
        fs::write(&path, r#"{ "schema_version": 0 }"#).unwrap();
        let store = ConfigStore::new(path);
        let cfg = store.load().unwrap().unwrap();
        assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
    }
}
