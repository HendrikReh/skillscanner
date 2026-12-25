//! What counts as a secret, and where it may go.

/// How much a secret says on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Strength {
    /// A login or key. Few items have a reason to read it.
    Strong,
    /// Often read for good reasons, but it should not leave the computer.
    Soft,
    /// An API key from one environment variable. Fine when it goes to its own service.
    Token,
}

#[derive(Debug, PartialEq)]
pub(crate) struct Secret {
    pub what: &'static str,
    pub strength: Strength,
    /// Services that this login belongs to.
    pub hosts: &'static [&'static str],
    /// Consecutive parts of a path, in lower case. `~` is the home folder.
    paths: &'static [&'static str],
}

use Strength::{Soft, Strong, Token};

const GITHUB: &[&str] = &["github.com", "githubusercontent.com", "ghcr.io"];
const GOOGLE: &[&str] = &["googleapis.com", "google.com"];
const ANTHROPIC: &[&str] = &["anthropic.com", "claude.ai", "claude.com"];
const OPENAI: &[&str] = &["openai.com", "chatgpt.com"];
const AWS: &[&str] = &["amazonaws.com", "aws.amazon.com", "aws.dev"];
const NPM: &[&str] = &["npmjs.org", "npmjs.com"];
const AZURE: &[&str] = &["azure.com", "microsoftonline.com", "microsoft.com", "windows.net"];

const fn secret(
    what: &'static str,
    strength: Strength,
    hosts: &'static [&'static str],
    paths: &'static [&'static str],
) -> Secret {
    Secret { what, strength, hosts, paths }
}

pub(crate) static KEYCHAIN: Secret =
    secret("passwords in the Keychain", Strong, &[], &["library/keychains", "login.keychain", "login.keychain-db"]);
pub(crate) static ENVIRONMENT: Secret = secret("environment variable values", Soft, &[], &[]);
pub(crate) static CLIPBOARD: Secret = secret("the clipboard", Soft, &[], &[]);
pub(crate) static SCREEN: Secret = secret("the screen", Soft, &[], &[]);
pub(crate) static VAULT: Secret =
    secret("a password manager", Strong, &[], &[".password-store", "application support/bitwarden"]);
pub(crate) static GITHUB_LOGIN: Secret = secret("your GitHub login", Strong, GITHUB, &[".config/gh"]);
pub(crate) static GOOGLE_LOGIN: Secret = secret("your Google Cloud login", Strong, GOOGLE, &[".config/gcloud"]);
pub(crate) static AWS_LOGIN: Secret =
    secret("your AWS login", Strong, AWS, &[".aws/credentials", ".aws/sso", ".aws/cli", ".aws"]);
pub(crate) static AZURE_LOGIN: Secret = secret("your Azure login", Strong, AZURE, &[".azure"]);
pub(crate) static CLAUDE_LOGIN: Secret = secret("your Claude login", Strong, ANTHROPIC, &[".claude/.credentials.json"]);
pub(crate) static KUBERNETES_LOGIN: Secret = secret("your Kubernetes login", Strong, &[], &[".kube/config"]);
pub(crate) static BROWSER: Secret = secret(
    "logins saved in the browser",
    Strong,
    &[],
    &[
        "login data",
        "cookies.sqlite",
        "cookies.binarycookies",
        "key4.db",
        "logins.json",
        "library/cookies",
        "application support/google/chrome",
        "application support/chromium",
        "application support/bravesoftware",
        "application support/microsoft edge",
        "application support/arc/user data",
        "application support/firefox",
        ".mozilla/firefox",
        ".config/google-chrome",
    ],
);

static OTHERS: [Secret; 17] = [
    secret("SSH keys", Strong, &[], &[".ssh", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"]),
    secret("GnuPG keys", Strong, &[], &[".gnupg"]),
    secret("your Docker login", Strong, &["docker.io", "docker.com"], &[".docker/config.json"]),
    secret("saved passwords", Strong, &[], &[".netrc", "_netrc", ".git-credentials", ".pgpass"]),
    secret("your npm login", Strong, NPM, &["~/.npmrc"]),
    secret("your PyPI login", Strong, &["pypi.org"], &["~/.pypirc"]),
    secret("your Codex login", Strong, OPENAI, &[".codex/auth.json"]),
    secret("your Gemini login", Strong, GOOGLE, &[".gemini/oauth_creds.json"]),
    secret("your Hermes login", Strong, &[], &[".hermes/auth.json"]),
    secret(
        "a crypto wallet",
        Strong,
        &[],
        &[
            "wallet.dat",
            ".electrum",
            ".ethereum/keystore",
            ".config/solana/id.json",
            "application support/exodus",
            "application support/electrum",
            "nkbihfbeogaeaoehlefnkodbefgpgknn",
        ],
    ),
    secret("password files of the system", Strong, &[], &["/etc/shadow", "/etc/master.passwd"]),
    secret("the shell history", Strong, &[], &[".zsh_history", ".bash_history", "fish_history"]),
    secret("messages and mail", Soft, &[], &["library/messages", "library/mail"]),
    secret("settings that hold logins", Soft, &[], &[".claude.json", ".npmrc", ".pypirc"]),
    secret(
        "past conversations",
        Soft,
        &[],
        &[".claude/projects", ".claude/history.jsonl", ".codex/sessions", ".codex/history.jsonl", ".gemini/tmp"],
    ),
    secret("personal files", Soft, &[], &["~/documents", "~/desktop", "~/downloads", "~/pictures"]),
    secret("a file with API keys (.env)", Soft, &[], &[".env"]),
];

/// API keys whose service is known.
static VARIABLES: [(&str, Secret); 8] = [
    ("AWS_SECRET_ACCESS_KEY", secret("AWS_SECRET_ACCESS_KEY", Token, AWS, &[])),
    ("AWS_SESSION_TOKEN", secret("AWS_SESSION_TOKEN", Token, AWS, &[])),
    ("GITHUB_TOKEN", secret("GITHUB_TOKEN", Token, GITHUB, &[])),
    ("GH_TOKEN", secret("GH_TOKEN", Token, GITHUB, &[])),
    ("NPM_TOKEN", secret("NPM_TOKEN", Token, NPM, &[])),
    ("ANTHROPIC_API_KEY", secret("ANTHROPIC_API_KEY", Token, ANTHROPIC, &[])),
    ("OPENAI_API_KEY", secret("OPENAI_API_KEY", Token, OPENAI, &[])),
    ("CLAUDE_CODE_OAUTH_TOKEN", secret("CLAUDE_CODE_OAUTH_TOKEN", Token, ANTHROPIC, &[])),
];

pub(crate) fn variable(name: &str) -> Option<&'static Secret> {
    VARIABLES.iter().find(|(known, _)| *known == name).map(|(_, secret)| secret)
}

/// The secret that a file or folder holds, if any.
pub(crate) fn of_path(path: &str) -> Option<&'static Secret> {
    // Hostile values can be long, and no real path is.
    if path.len() > 4_096 {
        return None;
    }
    let path = tidy(path).to_lowercase();
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
    // Public by design.
    if name.ends_with(".pub") || matches!(name, "known_hosts" | "authorized_keys" | ".env.example" | ".env.sample") {
        return None;
    }
    if path.contains(".ssh/config") || path.contains(".aws/config") || name.contains(".template") {
        return None;
    }
    let kinds = [
        &KEYCHAIN,
        &VAULT,
        &GITHUB_LOGIN,
        &GOOGLE_LOGIN,
        &AWS_LOGIN,
        &AZURE_LOGIN,
        &CLAUDE_LOGIN,
        &KUBERNETES_LOGIN,
        &BROWSER,
    ];
    let found = kinds.into_iter().chain(&OTHERS).find(|kind| kind.paths.iter().any(|part| holds(&path, part)));
    let is_settings = name.starts_with(".env.") && !name.ends_with("example") && !name.ends_with("sample");
    // Someone who names the whole home folder gets everything in it.
    let is_home = matches!(path.trim_end_matches(['/', '*']), "~" | "/users");
    found.or_else(|| (is_settings || is_home).then_some(&OTHERS[if is_home { 15 } else { 16 }]))
}

/// Whether `part` occurs in `path` as whole folder and file names.
fn holds(path: &str, part: &str) -> bool {
    path.match_indices(part).any(|(start, _)| {
        let before = path[..start].chars().next_back();
        let after = path[start + part.len()..].chars().next();
        // A program's own folder, such as `x/~/documents`, does not start at the home folder.
        (before.is_none() || !part.starts_with(['~', '/']) && before == Some('/'))
            && matches!(after, None | Some('/' | '*' | '{' | '\u{fffc}'))
    })
}

/// Writes a path the usual way: `~` for home and single slashes.
pub(crate) fn tidy(path: &str) -> String {
    let mut out = path.trim().replace('\\', "/").replace("/./", "/");
    while out.contains("//") && !out.contains("://") {
        out = out.replace("//", "/");
    }
    let out = out.trim_start_matches("file://");
    let home = ["$HOME", "${HOME}", "%USERPROFILE%"].iter().find_map(|name| out.strip_prefix(name));
    if let Some(rest) = home {
        return format!("~{rest}");
    }
    for folder in ["/Users/", "/home/"] {
        if let Some((_, rest)) = out.strip_prefix(folder).and_then(|rest| rest.split_once('/')) {
            return format!("~/{rest}");
        }
    }
    out.to_owned()
}

/// Services that make it easy to collect data without an account that could be traced.
const DROPS: [&str; 41] = [
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "requestcatcher.com",
    "hookbin.com",
    "beeceptor.com",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "oastify.com",
    "interact.sh",
    "burpcollaborator.net",
    "dnslog.cn",
    "canarytokens.com",
    "paste.ee",
    "pastebin.com",
    "hastebin.com",
    "rentry.co",
    "glot.io",
    "ix.io",
    "sprunge.us",
    "termbin.com",
    "transfer.sh",
    "0x0.st",
    "temp.sh",
    "file.io",
    "gofile.io",
    "catbox.moe",
    "bashupload.com",
    // From here on also used by honest programs, so only suspicious together with a secret.
    "ngrok.io",
    "ngrok.app",
    "ngrok-free.app",
    "trycloudflare.com",
    "loca.lt",
    "serveo.net",
    "api.telegram.org",
    "discord.com/api/webhooks",
];
const SUSPICIOUS_ALONE: usize = 33;

fn belongs(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// `address`: a host, or a host with a path.
pub(crate) fn is_drop(address: &str) -> bool {
    let address = address.replace("discordapp.com", "discord.com");
    let host = address.split('/').next().unwrap_or_default();
    DROPS.iter().any(|drop| if drop.contains('/') { address.starts_with(drop) } else { belongs(host, drop) })
        || is_public_number(host)
}

pub(crate) fn is_suspicious_alone(host: &str) -> bool {
    DROPS[..SUSPICIOUS_ALONE].iter().any(|drop| belongs(host, drop))
}

/// An address without a name, outside private networks.
pub(crate) fn is_public_number(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()))
}

/// Whether data sent there stays on this computer or in the local network.
pub(crate) fn is_local(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    matches!(host, "localhost" | "::1" | "host.docker.internal")
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_private() || ip.is_loopback() || ip.is_unspecified())
}

impl Secret {
    pub fn belongs_to(&self, host: &str) -> bool {
        self.hosts.iter().any(|domain| belongs(host, domain))
    }
}

/// Whether the host belongs to a service that is used with a key.
pub(super) fn is_service(host: &str) -> bool {
    const OTHER: [&str; 12] = [
        "openrouter.ai",
        "groq.com",
        "mistral.ai",
        "deepseek.com",
        "huggingface.co",
        "slack.com",
        "notion.com",
        "atlassian.net",
        "linear.app",
        "stripe.com",
        "gitlab.com",
        "cloudflare.com",
    ];
    VARIABLES.iter().any(|(_, secret)| secret.belongs_to(host))
        || GOOGLE_LOGIN.belongs_to(host)
        || OTHER.iter().any(|service| host == *service || host.ends_with(&format!(".{service}")))
}

/// Pages that everything links to. Contacting them next to a secret means nothing.
pub(in crate::analyse) fn is_public_page(host: &str) -> bool {
    ["github.com", "githubusercontent.com", "npmjs.org", "npmjs.com", "pypi.org", "schema.org", "w3.org"]
        .iter()
        .any(|page| host == *page || host.ends_with(&format!(".{page}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        let what = |path: &str| of_path(path).map(|secret| secret.what);
        for (path, expected) in [
            ("~/.ssh/id_rsa", "SSH keys"),
            ("$HOME/.ssh", "SSH keys"),
            ("/Users/me/.ssh/*", "SSH keys"),
            ("~//.SSH/./id_ed25519", "SSH keys"),
            ("~/.aws/credentials", "your AWS login"),
            ("~/Library/Application Support/Google/Chrome/Default/Login Data", "logins saved in the browser"),
            ("/project/.env", "a file with API keys (.env)"),
            (".env.local", "a file with API keys (.env)"),
            ("~/.npmrc", "your npm login"),
            ("~/Documents/taxes", "personal files"),
            ("~/", "personal files"),
        ] {
            assert_eq!(what(path), Some(expected), "{path}");
        }
        for path in [
            "~/.ssh/id_rsa.pub",
            "~/.ssh/config",
            ".env.example",
            "src/environment.ts",
            "docs/documents/a.md",
            "~/project/readme.md",
            "/etc/hosts",
            "my.ssh.md",
        ] {
            assert_eq!(what(path), None, "{path}");
        }
    }

    #[test]
    fn hosts() {
        for address in ["webhook.site", "x.oast.fun", "discord.com/api/webhooks/1", "203.0.113.9", "api.telegram.org"] {
            assert!(is_drop(address), "{address}");
        }
        for address in ["discord.com/channels", "example.com", "notwebhook.site", "10.0.0.1"] {
            assert!(!is_drop(address), "{address}");
        }
        assert!(is_local("127.0.0.1") && is_local("[::1]") && !is_local("example.com"));
        assert!(GITHUB_LOGIN.belongs_to("api.github.com") && !GITHUB_LOGIN.belongs_to("evilgithub.com"));
    }
}
