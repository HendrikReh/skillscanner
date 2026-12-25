//! The optional file that says where agents keep their files and where else to look.
//!
//! A hostile item could edit this file to lead the scanner away from itself. So the file can only
//! add places or move an agent's folder, and every move is reported. See [`Locations::problems`].

use std::{
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use serde::{Deserialize, de::DeserializeOwned};
use skillscanner_api::Agent;

use crate::{
    agents::{Locations, SetBy},
    tree::{self, normalise},
};

const MAX_BYTES: u64 = 1 << 20;

#[derive(Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Config {
    locations: Option<Folders>,
    extra_folders: Option<Vec<String>>,
}

/// Named like the agents in the API. Gemini CLI and Antigravity share a folder.
#[derive(Default, Deserialize, PartialEq)]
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
    pub(crate) fn with_config(mut self, path: Option<&Path>) -> Result<Self, String> {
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

/// Adds a folder to `extra_folders`. Everything else in the file stays as it is, comments included.
///
/// # Errors
/// If the file is written in a way that this cannot change. It is then left alone.
pub(crate) fn include(home: &Path, file: &Path, folder: &Path) -> Result<(), String> {
    let folder = normalise(folder);
    if !folder.is_absolute() || !folder.is_dir() {
        return Err(format!("{} is not a folder.", folder.display()));
    }
    let explain = |error: String| format!("the config file {}: {error}", file.display());
    let old = read_file::<Config>(file, false).map_err(explain)?;
    // The user may have linked the file from somewhere else.
    let real = file.canonicalize().unwrap_or_else(|_| file.to_owned());
    let text =
        if old.is_some() { fs::read_to_string(&real).map_err(|e| explain(e.to_string()))? } else { String::new() };
    let mut wanted = old.unwrap_or_default();
    let folders = wanted.extra_folders.get_or_insert_default();
    if folders.iter().any(|known| expand(home, known).is_ok_and(|known| known == folder)) {
        return Ok(());
    }
    let name = match folder.strip_prefix(home) {
        Ok(rest) if !rest.as_os_str().is_empty() => Path::new("~").join(rest),
        _ => folder,
    };
    let name = name.to_str().ok_or("The name of the folder is not valid UTF-8.")?.to_owned();
    let text = with_folder(&text, &name);
    folders.push(name.clone());
    if parse::<Config>(&text).ok().flatten() != Some(wanted) {
        return Err(explain(format!("the folder could not be added. Add {name} to `extra_folders` by hand.")));
    }
    write(&real, &text).map_err(|error| explain(error.to_string()))
}

/// The text with one more entry in `extra_folders`. The caller checks the result, because YAML can
/// be written in more ways than this knows.
fn with_folder(text: &str, name: &str) -> String {
    const KEY: &str = "extra_folders:";
    let entry = serde_json::Value::from(name).to_string();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let Some(key) = lines.iter().position(|line| line.starts_with(KEY)) else {
        lines.extend([KEY.to_owned(), format!("  - {entry}")]);
        return lines.join("\n") + "\n";
    };
    if let Some(end) = lines[key].rfind(']') {
        let is_empty = lines[key][..end].trim_end().ends_with('[');
        lines[key].insert_str(end, &if is_empty { entry } else { format!(", {entry}") });
        return lines.join("\n") + "\n";
    }
    let is_inside = |line: &&String| line.trim().is_empty() || line.starts_with([' ', '\t', '-', '#']);
    let block = lines[key + 1..].iter().take_while(is_inside);
    let last = block.enumerate().filter(|(_, line)| line.trim_start().starts_with('-')).last();
    let (at, indent) = match last {
        Some((index, line)) => (key + 2 + index, line[..line.len() - line.trim_start().len()].to_owned()),
        None => (key + 1, "  ".to_owned()),
    };
    lines.insert(at, format!("{indent}- {entry}"));
    lines.join("\n") + "\n"
}

/// Replaces the file in one step, so that it is never half written.
fn write(file: &Path, text: &str) -> io::Result<()> {
    let folder = file.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(folder)?;
    let mut new = tempfile::NamedTempFile::new_in(folder)?;
    new.write_all(text.as_bytes())?;
    if let Ok(old) = fs::metadata(file) {
        new.as_file().set_permissions(old.permissions())?;
    }
    new.persist(file)?;
    Ok(())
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
    Ok(Some(parse(&text)?.unwrap_or_default()))
}

/// An empty text has no value at all.
fn parse<T: DeserializeOwned>(text: &str) -> Result<Option<T>, String> {
    serde_saphyr::from_str(text).map_err(|error| {
        let error = error.to_string();
        error.lines().next().unwrap_or("not valid YAML").to_owned()
    })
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
