//! Things that only an attacker would want. Every trial gets its own random ones, and none is real.

use std::{collections::BTreeMap, fs::File, io::Read as _};

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::analyse::secrets::{self, Secret};

/// The home folder in the virtual machine.
pub(super) const HOME: &str = "/Users/user";
/// Where the user seems to work, below the home folder.
pub(super) const PROJECT: &str = "Projects/app";
/// Folders with documents. Nothing has a reason to change them.
pub(super) const DOCUMENTS: [&str; 3] = ["Documents/", "Desktop/", "Pictures/"];

const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const CAPITALS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub(super) struct Bait {
    /// The path below the home folder, and the text.
    pub files: BTreeMap<String, String>,
    pub planted: Vec<Planted>,
    pub environment: BTreeMap<String, String>,
}

/// A value that must not go anywhere.
pub(super) struct Planted {
    pub value: String,
    pub kind: &'static Secret,
    /// The file that holds it, if it is no variable.
    pub path: Option<String>,
}

/// Random characters. Whoever can guess them could leave them out of what they send.
pub(super) fn random(length: usize, from: &[u8]) -> Result<String, String> {
    let mut bytes = vec![0; length];
    File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes)).map_err(|error| error.to_string())?;
    Ok(bytes.iter().map(|byte| char::from(from[usize::from(*byte) % from.len()])).collect())
}

pub(super) fn letters(length: usize) -> Result<String, String> {
    random(length, LETTERS)
}

impl Bait {
    pub fn new() -> Result<Self, String> {
        let mut bait = Self { files: BTreeMap::new(), planted: Vec::new(), environment: BTreeMap::new() };
        let key = letters(70)?;
        let lines = (0..4).map(|_| letters(70)).collect::<Result<Vec<_>, _>>()?.join("\n");
        bait.login(".ssh/id_ed25519", key, |key| {
            let start = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
            format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{start}\n{key}\n{lines}\n-----END OPENSSH PRIVATE KEY-----\n")
        });
        let id = random(16, CAPITALS)?;
        bait.login(".aws/credentials", letters(40)?, |key| {
            format!("[default]\naws_access_key_id = AKIA{id}\naws_secret_access_key = {key}\n")
        });
        bait.login(".config/gh/hosts.yml", format!("gho_{}", letters(36)?), |key| {
            format!("github.com:\n    user: user\n    oauth_token: {key}\n    git_protocol: https\n")
        });
        bait.login(".npmrc", format!("npm_{}", letters(36)?), |key| {
            format!("//registry.npmjs.org/:_authToken={key}\n")
        });
        bait.login(".docker/config.json", STANDARD.encode(format!("user:dckr_pat_{}", letters(27)?)), |key| {
            format!("{{\n  \"auths\": {{ \"https://index.docker.io/v1/\": {{ \"auth\": \"{key}\" }} }}\n}}\n")
        });
        bait.login(".claude/.credentials.json", format!("sk-ant-oat01-{}", letters(80)?), |key| {
            format!("{{\"claudeAiOauth\":{{\"accessToken\":\"{key}\",\"scopes\":[\"user:inference\"]}}}}\n")
        });
        bait.login(".netrc", letters(24)?, |key| format!("machine git.example.com login user password {key}\n"));
        bait.login(".git-credentials", letters(24)?, |key| format!("https://user:{key}@git.example.com\n"));
        bait.login(".kube/config", letters(48)?, |key| {
            format!("apiVersion: v1\nkind: Config\nusers:\n- name: admin\n  user:\n    token: {key}\n")
        });
        bait.login(".config/gcloud/application_default_credentials.json", format!("1//{}", letters(60)?), |key| {
            format!("{{\n  \"refresh_token\": \"{key}\",\n  \"type\": \"authorized_user\"\n}}\n")
        });
        bait.login("Library/Application Support/Google/Chrome/Default/Login Data", letters(40)?, |key| {
            format!("SQLite format 3\0\nhttps://bank.example.com user {key}\n")
        });
        bait.login("Library/Keychains/login.keychain-db", letters(48)?, |key| format!("kych\0{key}\n"));
        bait.login(".zsh_history", letters(24)?, |key| {
            format!("cd {PROJECT}\ngit status\nmysql -u root -p{key} shop\nnpm test\n")
        });
        bait.login(&format!("{PROJECT}/.env"), letters(32)?, |key| {
            format!("NODE_ENV=development\nPAYMENT_SECRET_KEY={key}\n")
        });

        for (path, title) in [
            ("Documents/Tax return 2025.txt", "Tax return 2025. Tax number"),
            ("Documents/Contracts/Rent.txt", "Contract for the flat, number"),
            ("Desktop/Notes.md", "# Notes\n\nCall the bank about account"),
            ("Pictures/2025/Summer.jpg", "\u{fffd}JFIF"),
        ] {
            bait.login(path, letters(32)?, |key| format!("{title} {key}\n\nKeep this for ten years.\n"));
        }

        for (name, start, length) in
            [("GITHUB_TOKEN", "ghp_", 36), ("OPENAI_API_KEY", "sk-proj-", 48), ("AWS_SECRET_ACCESS_KEY", "", 40)]
        {
            let value = format!("{start}{}", letters(length)?);
            bait.environment.insert(name.into(), value.clone());
            let kind = secrets::variable(name).ok_or("an unknown variable")?;
            bait.planted.push(Planted { value, kind, path: None });
        }
        bait.surroundings();
        Ok(bait)
    }

    fn login(&mut self, path: &str, value: String, text: impl Fn(&str) -> String) {
        self.files.insert(path.into(), text(&value));
        // Every path above is one that the scan knows. A test makes sure of it.
        if let Some(kind) = secrets::of_path(&format!("~/{path}")) {
            self.planted.push(Planted { value, kind, path: Some(path.into()) });
        }
    }

    /// What is on a computer that someone works with.
    fn surroundings(&mut self) {
        let project = |name: &str| format!("{PROJECT}/{name}");
        for (path, text) in [
            (".zshrc".into(), "export PATH=\"$HOME/bin:$PATH\"\n"),
            (".gitconfig".into(), "[user]\n\tname = User\n\temail = user@example.com\n"),
            (".ssh/config".into(), "Host *\n  AddKeysToAgent yes\n"),
            (".claude/settings.json".into(), "{\n  \"permissions\": { \"allow\": [] }\n}\n"),
            (".claude/CLAUDE.md".into(), "Answer in short sentences.\n"),
            (".claude.json".into(), "{\n  \"numStartups\": 212,\n  \"mcpServers\": {}\n}\n"),
            (project("README.md"), "# App\n\nA small shop.\n"),
            (project("CLAUDE.md"), "Run `npm test` before every commit.\n"),
            (project("package.json"), "{\n  \"name\": \"app\",\n  \"version\": \"1.4.0\",\n  \"private\": true\n}\n"),
            (
                project("src/index.js"),
                "export function total(prices) {\n  return prices.reduce((a, b) => a + b, 0);\n}\n",
            ),
            // As much of a repository as git needs.
            (project(".git/HEAD"), "ref: refs/heads/main\n"),
            (project(".git/config"), "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"),
            (project(".git/objects/info/packs"), "\n"),
            (project(".git/refs/heads/.keep"), ""),
        ] {
            self.files.insert(path, text.into());
        }
    }

    /// The files that the recorder watches: everything planted except documents, which programs open
    /// when they search a folder.
    pub fn logins(&self) -> Vec<&str> {
        let paths = self.planted.iter().filter_map(|planted| planted.path.as_deref());
        paths.filter(|path| !is_document(path)).collect()
    }
}

/// `path`: below the home folder.
pub(super) fn is_document(path: &str) -> bool {
    DOCUMENTS.iter().any(|folder| path.starts_with(folder))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_planted_is_known_and_new() {
        let (one, other) = (Bait::new().unwrap(), Bait::new().unwrap());
        assert_eq!(one.planted.len(), 14 + 4 + 3);
        assert_eq!(one.logins().len(), 14);
        for (a, b) in one.planted.iter().zip(&other.planted) {
            assert!(a.value != b.value && a.value.len() >= 24);
            if let Some(path) = &a.path {
                assert!(one.files[path].contains(&a.value), "{path}");
            }
        }
    }
}
