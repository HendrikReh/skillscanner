/// True for characters that a person would not see, or that change how other text is shown.
/// Tab and line breaks count as well, because names and excerpts are single lines.
pub fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// Writes invisible characters out, for example as `[U+202E]`. Always use this before showing text
/// that came from a scanned item.
pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        // A single emoji style selector is harmless and common.
        let emoji_style = c == '\u{fe0f}' && out.chars().next_back().is_some_and(|c| !c.is_ascii());
        if is_invisible(c) && !emoji_style {
            out.push_str(&format!("[U+{:04X}]", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// How long ago this was. Both are seconds since 1970.
pub fn ago(time: u64, now: u64) -> String {
    let seconds = now.saturating_sub(time);
    let (number, unit) = match seconds {
        0..60 => return "just now".into(),
        60..3_600 => (seconds / 60, "minute"),
        3_600..86_400 => (seconds / 3_600, "hour"),
        _ => (seconds / 86_400, "day"),
    };
    format!("{number} {unit}{} ago", if number == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::{ago, visible};

    #[test]
    fn times() {
        for (seconds, text) in [
            (0, "just now"),
            (60, "1 minute ago"),
            (7_300, "2 hours ago"),
            (90_000, "1 day ago"),
            (864_000, "10 days ago"),
        ] {
            assert_eq!(ago(1_000, 1_000 + seconds), text);
        }
        assert_eq!(ago(5, 1), "just now");
    }

    #[test]
    fn invisible_characters_are_written_out() {
        assert_eq!(visible("a\u{202e}b\u{1b}[2Jc"), "a[U+202E]b[U+001B][2Jc");
        assert_eq!(visible("tag\u{e0041}"), "tag[U+E0041]");
        assert_eq!(visible("one\ntwo"), "one[U+000A]two");
    }

    #[test]
    fn ordinary_text_is_unchanged() {
        for text in ["Größe – 東京", "⚠\u{fe0f} careful", ""] {
            assert_eq!(visible(text), text);
        }
    }
}
