//! The optional file that says where agents keep their files and where else to look.
//!
//! A hostile item could edit this file to lead the scanner away from itself. So the file can only
//! add places or move an agent's folder, and every move is reported. See [`Locations::problems`].

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, de::DeserializeOwned};
use skillscanner_api::Agent;

use crate::{
    agents::{Locations, SetBy},
    tree::{self, normalise},
};

const MAX_BYTES: u64 = 1 << 20;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    locations: Option<Folders>,
    extra_folders: Option<Vec<String>>,
}

/// Named like the agents in the API. Gemini CLI and Antigravity share a folder.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Folders {
    claude: Option<String>,
    claude_desktop: Option<String>,
    codex: Option<String>,
    shared: Option<String>,
    gemini: Option<String>,
    hermes: Option<String>,
}

impl Locations {
    /// Where the config file is, unless the user names another one.
    pub fn config_file(&self) -> PathBuf {
        self.home.join(".config/skillscanner/config.yaml")
    }

    /// Applies a config file. Without a `path`, the usual file is used if there is one.
    ///
    /// # Errors
    /// A file that cannot be understood is never ignored: it may name a folder to check.
    pub fn with_config(mut self, path: Option<&Path>) -> Result<Self, String> {
        let file = path.map_or_else(|| self.config_file(), Path::to_owned);
        let explain = |error: String| format!("the config file {}: {error}", file.display());
        let Some(config) = read_file::<Config>(&file, path.is_some()).map_err(explain)? else { return Ok(self) };
        let folders = config.locations.unwrap_or_default();
        for (agent, name, folder) in [
            (Agent::Claude, "locations: claude", folders.claude),
            (Agent::ClaudeDesktop, "locations: claude-desktop", folders.claude_desktop),
            (Agent::Codex, "locations: codex", folders.codex),
            (Agent::Shared, "locations: shared", folders.shared),
            (Agent::Gemini, "locations: gemini", folders.gemini),
            (Agent::Hermes, "locations: hermes", folders.hermes),
        ] {
            if let Some(folder) = folder {
                let folder = expand(&self.home, &folder).map_err(|error| explain(format!("{name}: {error}")))?;
                self.move_folder(agent, folder, SetBy::Config(file.clone()));
            }
        }
        for folder in config.extra_folders.unwrap_or_default() {
            let folder = expand(&self.home, &folder).map_err(|error| explain(format!("extra_folders: {error}")))?;
            self.extra_folders.push(folder);
        }
        Ok(self)
    }
}

/// Reads a YAML file. `None`: there is none, and it `must_exist` only if the user named it.
pub(crate) fn read_file<T: Default + DeserializeOwned>(file: &Path, must_exist: bool) -> Result<Option<T>, String> {
    // Not `exists`: a link that leads nowhere is a mistake, not a missing file.
    match fs::symlink_metadata(file) {
        Err(error) if !must_exist && matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {
            return Ok(None);
        }
        found => found.map_err(|error| error.to_string())?,
    };
    // Dotfile managers often link such files.
    let real = file.canonicalize().map_err(|error| error.to_string())?;
    let (data, _) = tree::read_file(&real, MAX_BYTES).map_err(|error| error.to_string())?;
    let text = String::from_utf8(data).map_err(|_| "not valid UTF-8".to_owned())?;
    // An empty file has no value at all.
    let value: Option<T> = serde_saphyr::from_str(&text).map_err(|error| {
        let error = error.to_string();
        error.lines().next().unwrap_or("not valid YAML").to_owned()
    })?;
    Ok(Some(value.unwrap_or_default()))
}

fn expand(home: &Path, folder: &str) -> Result<PathBuf, String> {
    let path = match folder.strip_prefix('~') {
        Some("") => home.to_owned(),
        Some(rest) if rest.starts_with('/') => home.join(rest.trim_start_matches('/')),
        _ => PathBuf::from(folder),
    };
    if path.is_absolute() {
        Ok(normalise(&path))
    } else {
        Err(format!("\"{folder}\" must be a full path or start with ~/"))
    }
}
