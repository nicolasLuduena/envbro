//! Makes characters visible that a terminal would act on or not show. Everything that others may
//! have written goes through here before it is printed.

use std::io::Write;
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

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

/// Takes a text back that `escape` made of `original` and a person may have changed.
pub fn unescape(text: &str, original: &str) -> String {
    let mut text = text.to_owned();
    for c in original.chars() {
        if let Some(escaped) = escaped(c) {
            text = text.replace(&escaped, c.encode_utf8(&mut [0; 4]));
        }
    }
    text
}

/// `None` if the character can be printed as it is. `escape_debug` isn't the one to ask: whether it
/// escapes combining marks such as accents depends on the version of Rust.
pub fn escaped(c: char) -> Option<String> {
    match c {
        ' '..='~' => None,
        '\0' => Some(r"\0".to_owned()),
        '\t' | '\n' | '\r' => Some(c.escape_default().to_string()),
        _ if is_invisible(c) || is_unprintable(c) => Some(c.escape_unicode().to_string()),
        _ => None,
    }
}

/// Control and formatting characters, those that no standard gives a meaning, and spaces that look
/// like the usual one.
fn is_unprintable(c: char) -> bool {
    use GeneralCategoryGroup::{Other, Separator};
    matches!(c.general_category_group(), Other | Separator)
}

/// What Unicode calls `Default_Ignorable_Code_Point`: terminals show nothing for these, so a text
/// could hide something from a person.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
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

    /// The accents of names in many languages, also where they come first.
    #[test]
    fn combining_marks_stay_as_they_are() {
        for text in ["\u{301}e", "Vie\u{323}\u{302}t", "हिन्दी", "ภาษาไทย"]
        {
            assert_eq!(escape(text), text);
            assert_eq!(escape_json(text), text);
        }
        assert_eq!(
            escape("\0\u{a0}\u{2028}\u{e000}\u{378}"),
            r"\0\u{a0}\u{2028}\u{e000}\u{378}"
        );
    }

    /// They could hide a text from a person, but not from an agent.
    #[test]
    fn invisible_characters_are_shown() {
        for c in "\u{34f}\u{180b}\u{fe00}\u{fe0f}\u{e0101}\u{e01ef}\u{ad}\u{3164}".chars() {
            let expected = format!("a\\u{{{:x}}}", u32::from(c));
            assert_eq!(escape(&format!("a{c}")), expected);
            assert!(!escape_json(&format!("\"a{c}\"")).contains(c));
        }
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
