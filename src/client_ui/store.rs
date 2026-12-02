//! The optional `--config` JSON file holding dashboard-edited mappings.
//!
//! The file never contains the tunnel token: unknown fields are rejected and
//! only mapping declarations and friendly names are written. Saves replace the
//! file atomically (temporary file + rename) with `0600` permissions on Unix.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use super::spec::{OwnerSpec, normalize_label};
use crate::error::{Error, Result};

const CONFIG_VERSION: u32 = 1;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    version: u32,
    #[serde(default)]
    mappings: Vec<SavedMapping>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedMapping {
    spec: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

/// A mapping with its optional user-set friendly name.
pub type LabeledSpec = (OwnerSpec, Option<String>);

#[derive(Debug, Clone)]
pub struct MappingStore {
    path: PathBuf,
}

impl MappingStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads saved mappings; `None` when the file does not exist yet.
    pub fn load(&self) -> Result<Option<Vec<LabeledSpec>>> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(self.error("cannot read", &error)),
        };
        let mut raw = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|error| self.error("cannot read", &error))?;
        if raw.len() as u64 > MAX_CONFIG_BYTES {
            return Err(self.error("cannot read", &"file is larger than 1 MiB"));
        }
        let config: ConfigFile =
            serde_json::from_str(&raw).map_err(|error| self.error("invalid JSON in", &error))?;
        if config.version != CONFIG_VERSION {
            return Err(self.error(
                "unsupported config in",
                &format!("version must be {CONFIG_VERSION}"),
            ));
        }
        let mappings = config
            .mappings
            .into_iter()
            .map(|saved| {
                let spec = OwnerSpec::parse(&saved.spec)?;
                let label = normalize_label(saved.label.as_deref())?;
                Ok((spec, label))
            })
            .collect::<Result<Vec<_>>>()
            .map_err(|error| self.error("invalid mapping in", &error))?;
        Ok(Some(mappings))
    }

    /// Atomically replaces the file with `mappings`.
    pub fn save(&self, mappings: &[LabeledSpec]) -> Result<()> {
        let config = ConfigFile {
            version: CONFIG_VERSION,
            mappings: mappings
                .iter()
                .map(|(spec, label)| SavedMapping {
                    spec: spec.to_string(),
                    label: label.clone(),
                })
                .collect(),
        };
        let mut bytes = serde_json::to_vec_pretty(&config)
            .map_err(|error| self.error("cannot encode", &error))?;
        bytes.push(b'\n');
        write_atomic(&self.path, &bytes).map_err(|error| self.error("cannot save", &error))
    }

    fn error(&self, action: &str, detail: &dyn std::fmt::Display) -> Error {
        Error::Other(format!("{action} {}: {detail}", self.path.display()))
    }
}

/// Replaces `path` with `bytes` through a fresh owner-only (0600 on Unix)
/// temporary file and a rename, so readers never see a partial file.
pub(super) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "config path has no file name")
    })?;
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_private_dir(dir)?;
    let temp = dir.join(format!(
        ".{}.{}-{:016x}.tmp",
        file_name.to_string_lossy(),
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options.open(&temp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    });
    if result.is_err() {
        let _ = fs::remove_file(&temp);
        return result;
    }
    #[cfg(unix)]
    if let Ok(directory) = File::open(dir) {
        // Persist the rename itself; best effort.
        let _ = directory.sync_all();
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "careless-tunnel-store-{name}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn missing_file_loads_as_none_and_save_round_trips() {
        let dir = temp_dir("roundtrip");
        let store = MappingStore::new(dir.join("nested").join("mappings.json"));
        assert!(store.load().unwrap().is_none());

        let mappings = vec![
            (
                OwnerSpec::parse("domain:dnd.example.com:30000").unwrap(),
                Some("Friday game".to_owned()),
            ),
            (OwnerSpec::parse("tcp:25565").unwrap(), None),
        ];
        store.save(&mappings).unwrap();
        assert_eq!(store.load().unwrap().unwrap(), mappings);

        let leftovers: Vec<_> = fs::read_dir(store.path().parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("mappings.json")]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_unknown_fields_bad_versions_and_bad_specs() {
        let dir = temp_dir("invalid");
        let path = dir.join("mappings.json");
        let store = MappingStore::new(path.clone());
        for body in [
            r#"{"version":1,"mappings":[],"token":"x"}"#,
            r#"{"version":2,"mappings":[]}"#,
            r#"{"version":1,"mappings":[{"spec":"tcp:0"}]}"#,
            r#"{"version":1,"mappings":[{"spec":"token:abc"}]}"#,
            "not json",
        ] {
            fs::write(&path, body).unwrap();
            let error = store.load().unwrap_err().to_string();
            assert!(error.contains("mappings.json"), "{error}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
