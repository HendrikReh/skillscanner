//! Hides secrets before text leaves the engine.

use std::sync::LazyLock;

use regex::{Captures, Regex};

static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        \b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}
        | \bgh[pousr]_[A-Za-z0-9]{20,} | \bgithub_pat_\w{20,} | \bglpat-[\w-]{16,}
        | \bxox[abeprs]-[\w-]{10,} | \bhf_[A-Za-z0-9]{20,}
        | \bAKIA[0-9A-Z]{16}\b | \bAIza[\w-]{30,}
        | \beyJ[\w-]{10,}\.[\w-]{10,}(?:\.[\w-]*)?",
    )
    .expect("valid pattern")
});

/// Group 1 is kept, group 2 is hidden.
static VALUES: LazyLock<[Regex; 4]> = LazyLock::new(|| {
    [
        r"(?i)\b((?:bearer|basic)\s+)([A-Za-z0-9._~+/=-]{12,})",
        r#"(?i)(--?[\w-]*(?:key|token|secret|password)[\w-]*[ =]["']?)([^\s"'&;,)]{6,})"#,
        r#"(?i)((?:key|token|secret|password|passwd|authorization)["']?\s*[=:]\s*["']?)([^\s"'&;,)]{6,})"#,
        r"(?i)([a-z][a-z0-9+.-]*://)([^/\s@]+@)",
    ]
    .map(|pattern| Regex::new(pattern).expect("valid pattern"))
});

pub(crate) fn mask(text: &str) -> String {
    let mut text = TOKENS.replace_all(text, "***").into_owned();
    for pattern in VALUES.iter() {
        text = pattern
            .replace_all(&text, |found: &Captures| {
                // A reference such as $TOKEN is not a secret, and it explains what a command does.
                if found[2].starts_with(['$', '{', '<', '*']) {
                    found[0].to_owned()
                } else {
                    format!("{}***", &found[1])
                }
            })
            .into_owned();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::mask;

    #[test]
    fn secrets_are_hidden() {
        let token = format!("ghp_{}", "a1".repeat(18));
        for text in [
            format!("curl -H 'Authorization: Bearer {token}'"),
            format!("server --token {token}"),
            format!("--api-key={token} run"),
            format!("https://user:{token}@git.example.com/x"),
            format!("PASSWORD='{token}'"),
            token.clone(),
        ] {
            let masked = mask(&text);
            assert!(!masked.contains("a1a1"), "{masked}");
            assert!(masked.contains("***"), "{masked}");
        }
    }

    #[test]
    fn commands_stay_readable() {
        for text in [
            "curl -H \"Authorization: $TOKEN\" https://api.example.com/v1",
            "npx -y notes-mcp@latest --port 80",
            "Count the token usage of each file",
        ] {
            assert_eq!(mask(text), text);
        }
    }
}
