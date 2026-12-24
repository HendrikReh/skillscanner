//! Lenient parsing of settings files, with limits for hostile input.

use serde_json::Value;

pub(crate) fn json(text: &str) -> Result<Value, String> {
    let text = text.trim_start_matches('\u{feff}');
    // Several agents allow comments and trailing commas.
    serde_json::from_str(text)
        .or_else(|error| serde_json::from_str(&without_comments(text)).map_err(|_| error))
        .map_err(|error| format!("not valid JSON: {error}"))
}

pub(crate) fn toml(text: &str) -> Result<Value, String> {
    toml::from_str(text).map_err(|error| format!("not valid TOML: {}", error.message()))
}

pub(crate) fn yaml(text: &str) -> Result<Value, String> {
    serde_saphyr::from_str(text).map_err(|error| {
        let error = error.to_string();
        format!("not valid YAML: {}", error.lines().next().unwrap_or_default())
    })
}

/// Picks the format from the file name.
pub(crate) fn by_name(path: &str, text: &str) -> Result<Value, String> {
    match path.rsplit('.').next() {
        Some("toml") => toml(text),
        Some("yaml" | "yml") => yaml(text),
        _ => json(text),
    }
}

fn without_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_string => {
                out.push(c);
                out.extend(chars.next());
                continue;
            }
            '"' => in_string = !in_string,
            '/' if !in_string && chars.peek() == Some(&'/') => {
                while chars.next_if(|c| *c != '\n').is_some() {}
                continue;
            }
            '/' if !in_string && chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
                continue;
            }
            '}' | ']' if !in_string => {
                let end = out.trim_end();
                if end.ends_with(',') {
                    out.truncate(end.len() - 1);
                }
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

/// The line, counted from 1, that contains `needle` as written in JSON, TOML or YAML.
pub(crate) fn line_of(text: &str, needle: &str) -> Option<u32> {
    if needle.is_empty() {
        return None;
    }
    let escaped = Value::from(needle).to_string();
    let escaped = &escaped[1..escaped.len() - 1];
    // Apple's JSON writer escapes slashes as well.
    let start = text.find(needle).or_else(|| text.find(escaped)).or_else(|| text.find(&escaped.replace('/', "\\/")))?;
    Some(line_at(text, start))
}

pub(crate) fn line_at(text: &str, offset: usize) -> u32 {
    text.as_bytes()[..offset].iter().filter(|byte| **byte == b'\n').count() as u32 + 1
}

/// The YAML header of a Markdown file and the byte offset at which the body starts.
pub(crate) fn front_matter(text: &str) -> Option<(&str, usize)> {
    let start = text.len() - text.trim_start_matches('\u{feff}').len();
    let rest = &text[start..];
    let first = rest.lines().next()?;
    if first.trim_end() != "---" {
        return None;
    }
    let header = first.len() + rest[first.len()..].find('\n')? + 1;
    let mut offset = header;
    for line in rest[header..].split_inclusive('\n') {
        if line.trim_end() == "---" {
            return Some((&rest[header..offset], start + offset + line.len()));
        }
        offset += line.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_with_comments_and_trailing_commas() {
        let text = "{ // note\n \"url\": \"https://a.example/*x*/\", /* b */ \"list\": [1, 2, ], }";
        let value = json(text).unwrap();
        assert_eq!(value["url"], "https://a.example/*x*/");
        assert_eq!(value["list"][1], 2);
        assert!(json("{ nope").is_err());
    }

    #[test]
    fn hostile_yaml_is_refused_quickly() {
        let mut bomb = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..12 {
            let refs = vec![format!("*a{}", i - 1); 10].join(", ");
            bomb.push_str(&format!("a{i}: &a{i} [{refs}]\n"));
        }
        assert!(yaml(&bomb).is_err());
        assert!(yaml(&"[".repeat(100_000)).is_err());
        assert!(json(&"[".repeat(100_000)).is_err());
        assert!(toml(&format!("a = {}", "[".repeat(100_000))).is_err());
    }

    #[test]
    fn front_matter_and_lines() {
        let text = "---\r\nname: x\r\n---\r\nBody";
        let (header, body) = front_matter(text).unwrap();
        assert_eq!(header, "name: x\r\n");
        assert_eq!(&text[body..], "Body");
        assert_eq!(front_matter("---\nname: x\n"), None);
        assert_eq!(line_of("a\n \"say \\\"hi\\\"\"", "say \"hi\""), Some(2));
    }
}
