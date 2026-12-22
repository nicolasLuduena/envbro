//! Makes characters visible that a terminal would act on or not show. Everything that others may
//! have written goes through here before it is printed.

/// For text on one line.
pub fn escape(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\\' | '\'' | '"' => c.to_string(),
            _ => c.escape_debug().to_string(),
        })
        .collect()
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
    let mut escaped = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '\n' || !c.escape_debug().to_string().starts_with("\\u") {
            escaped.push(c);
            continue;
        }
        for unit in c.encode_utf16(&mut [0; 2]) {
            escaped.push_str(&format!("\\u{unit:04x}"));
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminals_get_nothing_to_act_on() {
        assert_eq!(escape("a\x1b[2J\r\n\u{9b}é"), r"a\u{1b}[2J\r\n\u{9b}é");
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
