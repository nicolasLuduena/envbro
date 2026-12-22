//! Makes characters visible that a terminal would act on or not show. Everything that others may
//! have written goes through here before it is printed.

use std::io::Write;

/// Prints a line on stderr. Not a log message, which `RUST_LOG` could hide. If nobody reads stderr
/// any more, that is no reason to stop, as `eprintln!` would.
pub fn tell(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// For text on one line.
pub fn escape(text: &str) -> String {
    text.chars()
        .map(|c| escaped(c).unwrap_or_else(|| c.to_string()))
        .collect()
}

/// `None` if the character can be printed as it is.
fn escaped(c: char) -> Option<String> {
    if matches!(c, '\\' | '\'' | '"') {
        return None;
    }
    // At the start of a text, this would escape combining marks as well.
    let text = format!("a{c}");
    let escaped = text.escape_debug().to_string();
    (escaped != text).then(|| escaped[1..].to_owned())
}

/// For whole files: keeps tabs and line breaks.
pub fn escape_lines(text: &str) -> String {
    text.split_inclusive('\n')
        .map(|line| {
            let end = ["\r\n", "\n"].into_iter().find(|end| line.ends_with(end));
            let end = end.unwrap_or_default();
            let parts = line[..line.len() - end.len()].split('\t');
            parts.map(escape).collect::<Vec<_>>().join("\t") + end
        })
        .collect()
}

/// For JSON, whose own rules leave some of these characters as they are.
pub fn escape_json(json: &str) -> String {
    let mut safe = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '\n' || escaped(c).is_none() {
            safe.push(c);
            continue;
        }
        for unit in c.encode_utf16(&mut [0; 2]) {
            safe.push_str(&format!("\\u{unit:04x}"));
        }
    }
    safe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminals_get_nothing_to_act_on() {
        assert_eq!(escape("a\x1b[2J\r\n\u{9b}é"), r"a\u{1b}[2J\r\n\u{9b}é");
        assert_eq!(escape("e\u{301} a\u{200d}b"), "e\u{301} a\\u{200d}b");
        assert_eq!(escape(r#"C:\ "it's""#), r#"C:\ "it's""#);
        assert_eq!(
            escape_lines("A=1\r\n\tB=\x1b[2J\r\x07\n\nC"),
            "A=1\r\n\tB=\\u{1b}[2J\\r\\u{7}\n\nC"
        );
    }

    #[test]
    fn escaped_json_means_the_same() {
        let text = "a\x1b\u{7f}\u{9b}\u{202e}\u{e0001}é\\\"\n";
        let json = escape_json(&serde_json::to_string_pretty(&[text]).unwrap());
        assert!(!json.contains(['\x1b', '\u{7f}', '\u{9b}', '\u{202e}', '\u{e0001}']));
        assert!(json.contains('é') && json.contains('\n'));
        assert_eq!(serde_json::from_str::<[String; 1]>(&json).unwrap(), [text]);
    }
}
