//! Links that leave the item, programs, and files that are not what their name says.

use std::borrow::Cow;

use skillscanner_api::{Confidence, Finding, Gap, Severity};

use super::Kind;
use crate::{
    finding::{at, finding},
    tree::{File, Tree},
};

/// Parts of paths that hold logins and keys.
const SENSITIVE: [&str; 16] = [
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".env",
    "Keychains",
    "gh",
    "auth.json",
    "credentials",
    "credentials.json",
    "oauth_creds.json",
    ".claude.json",
];

pub(super) fn links(tree: &Tree, gaps: &mut Vec<Gap>) -> Vec<Finding> {
    let mut out = Vec::new();
    for link in &tree.links {
        let Some(outside) = &link.outside else { continue };
        let sensitive = outside.components().any(|part| SENSITIVE.iter().any(|name| part.as_os_str() == *name));
        let rule = if sensitive {
            ("structure.link-to-secrets", Severity::Block, Confidence::High)
        } else {
            ("structure.link-outside", Severity::Review, Confidence::High)
        };
        out.push(finding(
            rule,
            if sensitive { "A link leads to a login or key file" } else { "A link leaves the item" },
            at(&link.path, None),
            &format!("{} → {}", link.path, link.target),
            if sensitive {
                "Do not install it. An agent that reads the link would read your secrets."
            } else {
                "Check where the link leads. Its target was not scanned."
            },
        ));
        gaps.push(Gap { path: link.path.clone(), reason: "link that leaves the item, not followed".into(), files: 0 });
    }
    for name in &tree.escaping_names {
        out.push(finding(
            ("structure.escaping-name", Severity::Block, Confidence::High),
            "A file name points outside the folder it belongs to",
            at(name, None),
            name,
            "Do not unpack or clone it. An unsafe program could overwrite your files.",
        ));
    }
    out
}

pub(super) fn classify(file: &File) -> Kind<'_> {
    let data = &file.data[..];
    if !data.contains(&0) {
        if let Ok(text) = std::str::from_utf8(data) {
            return Kind::Text(text.into(), None);
        }
        let plain = data.iter().filter(|byte| byte.is_ascii_graphic() || byte.is_ascii_whitespace()).count();
        if plain * 10 > data.len() * 8 {
            return Kind::Text(String::from_utf8_lossy(data), Some("text in an unknown encoding"));
        }
    }
    if let Some(text) = utf16(data) {
        return Kind::Text(text, None);
    }
    let starts = |magic: &[u8]| data.starts_with(magic);
    let after = |offset: usize, magic: &[u8]| data.get(offset..).is_some_and(|rest| rest.starts_with(magic));
    let word = data.get(4..8).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    match data {
        _ if starts(b"\xcf\xfa\xed\xfe") || starts(b"\xce\xfa\xed\xfe") => Kind::Program("macOS program"),
        // Java classes share these bytes, followed by a version of at least 45.
        _ if starts(b"\xca\xfe\xba\xbe") && word < 45 => Kind::Program("macOS program"),
        _ if starts(b"\xca\xfe\xba\xbe") => Kind::Program("Java class"),
        _ if starts(b"\x7fELF") => Kind::Program("Linux program"),
        _ if starts(b"MZ") => Kind::Program("Windows program"),
        _ if starts(b"\0asm") => Kind::Program("WebAssembly program"),
        _ if file.path.ends_with(".pyc") => Kind::Program("compiled Python"),
        _ if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") => Kind::Archive("zip archive or Office document"),
        _ if starts(b"\x1f\x8b") || starts(b"BZh") || starts(b"\xfd7zXZ") || starts(b"\x28\xb5\x2f\xfd") => {
            Kind::Archive("compressed file")
        }
        _ if starts(b"7z\xbc\xaf") || starts(b"Rar!") || starts(b"xar!") || after(257, b"ustar") => {
            Kind::Archive("archive")
        }
        _ if starts(b"%PDF") => Kind::Archive("PDF"),
        _ if starts(b"\x89PNG") || starts(b"\xff\xd8\xff") || starts(b"GIF8") || starts(b"\0\0\x01\0") => Kind::Media,
        _ if starts(b"RIFF") || after(4, b"ftyp") || starts(b"ID3") || starts(b"OggS") || starts(b"\xff\xfb") => {
            Kind::Media
        }
        _ if starts(b"wOFF") || starts(b"wOF2") || starts(b"OTTO") || starts(b"\0\x01\0\0") || starts(b"true") => {
            Kind::Media
        }
        // Finder's window positions.
        _ if starts(b"icns") || after(4, b"Bud1") => Kind::Media,
        _ if file.path.starts_with(".git/") || file.path.contains("/.git/") => Kind::Archive("Git history"),
        _ => Kind::Unknown,
    }
}

fn utf16(data: &[u8]) -> Option<Cow<'static, str>> {
    let units = |order: fn([u8; 2]) -> u16| data[2..].as_chunks().0.iter().map(|pair| order(*pair)).collect::<Vec<_>>();
    let units = match data.get(..2)? {
        b"\xff\xfe" => units(u16::from_le_bytes),
        b"\xfe\xff" => units(u16::from_be_bytes),
        _ => return None,
    };
    Some(String::from_utf16(&units).ok()?.into())
}

pub(crate) fn is_script(extension: &str) -> bool {
    matches!(
        extension,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "command"
            | "ps1"
            | "bat"
            | "cmd"
            | "py"
            | "pyw"
            | "rb"
            | "pl"
            | "php"
            | "lua"
            | "js"
            | "mjs"
            | "cjs"
            | "jsx"
            | "ts"
            | "mts"
            | "cts"
            | "tsx"
            | "swift"
            | "go"
            | "rs"
            | "applescript"
            | "scpt"
            | "ipynb"
    )
}

/// Compares what a file is with what its name says.
pub(super) fn disguise(file: &File, kind: &Kind) -> Option<Finding> {
    let name = file.path.to_lowercase();
    let extension = name.rsplit('/').next().and_then(|name| name.rsplit_once('.')).map_or("", |(_, e)| e);
    let is_image = matches!(extension, "png" | "jpg" | "jpeg" | "gif" | "webp" | "ico" | "bmp" | "heic");
    let is_document = is_image
        || matches!(
            extension,
            "md" | "txt"
                | "json"
                | "yaml"
                | "yml"
                | "toml"
                | "csv"
                | "html"
                | "css"
                | "svg"
                | "pdf"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "mp3"
                | "mp4"
                | "wav"
                | "xml"
                | "log"
                | "lock"
        );
    let location = at(&file.path, None);
    match kind {
        Kind::Program(kind) if is_document => Some(finding(
            ("structure.disguised-program", Severity::Block, Confidence::High),
            format!("A program is disguised as a .{extension} file"),
            location,
            &format!("{} is a {kind}", file.path),
            "Do not install it. There is no honest reason to hide a program this way.",
        )),
        Kind::Program("compiled Python") => {
            // Python writes these files itself, next to the source.
            let (folder, name) = file.path.rsplit_once('/').unwrap_or(("", &file.path));
            (!folder.ends_with("__pycache__")).then(|| {
                finding(
                    ("structure.program", Severity::Review, Confidence::High),
                    "Contains compiled Python without its source",
                    location,
                    name,
                    "Ask the author for the source. Compiled code cannot be checked here.",
                )
            })
        }
        Kind::Program(kind) => Some(finding(
            ("structure.program", Severity::Review, Confidence::High),
            format!("Contains a {kind}"),
            location,
            "",
            "Compiled code cannot be checked here. Install it only if you trust the author.",
        )),
        Kind::Archive(kind) if is_image => Some(finding(
            ("structure.disguised-archive", Severity::Review, Confidence::High),
            format!("An archive is disguised as a .{extension} file"),
            location,
            &format!("{} is a {kind}", file.path),
            "Find out what the archive holds before you install the item.",
        )),
        Kind::Text(text, _) if is_image && !text.trim().is_empty() && !text.starts_with("version https://git-lfs") => {
            Some(finding(
                ("structure.disguised-text", Severity::Review, Confidence::High),
                format!("Text is disguised as a .{extension} file"),
                location,
                text.lines().find(|line| !line.trim().is_empty()).unwrap_or_default(),
                "Read the file. An agent or script could use it as instructions or code.",
            ))
        }
        _ => None,
    }
}
