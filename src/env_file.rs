//! Reads and changes env files: lines of `KEY=value` with comments, blank lines, `export` and
//! quotes. Values are taken literally. `$OTHER` in them is not replaced.

use crate::name::Key;
use anyhow::{anyhow, bail, Result};
use std::ops::Range;

/// No `Debug`, which would print the value.
pub struct Variable {
    pub key: Key,
    pub value: String,
    /// Where the value is in the file, with its quotes.
    span: Range<usize>,
}

impl Variable {
    /// The line of `text`, which it was read from, where it starts.
    pub fn line(&self, text: &str) -> usize {
        line_at(text, self.span.start)
    }

    /// Whether this looks like the last line of a longer value in Base64 that lacks its quotes. Then
    /// `key` is a part of that value. A few real keys look like that too, such as an empty `ApiKeys`.
    pub fn may_be_no_key(&self) -> bool {
        let has = |is: fn(&u8) -> bool| self.key.bytes().any(|b| is(&b));
        match self.value.as_str() {
            "=" => true,
            "" => {
                (self.key.len() + "=".len()).is_multiple_of(4)
                    && !self.key.contains('.')
                    && has(u8::is_ascii_lowercase)
                    && has(u8::is_ascii_uppercase)
            }
            _ => false,
        }
    }
}

/// All variables in the order of the file. If a key is there twice, the last one counts.
///
/// Errors give the line, but never what is in it.
pub fn parse(text: &str) -> Result<Vec<Variable>> {
    let mut found = vec![];
    let mut at = if text.starts_with('\u{feff}') { 3 } else { 0 };
    loop {
        at += blank_len(&text[at..], char::is_whitespace);
        let rest = &text[at..];
        if rest.is_empty() {
            return Ok(found);
        }
        if rest.starts_with('#') {
            at += line_len(rest);
            continue;
        }
        let (variable, len) = parse_assignment(rest, at).map_err(|e| {
            let line = line_at(text, at);
            anyhow!("Line {line} of the env file {e}")
        })?;
        found.push(variable);
        at += len;
    }
}

/// Reads the assignment that `text` starts with, up to the end of its line. `offset` is where
/// `text` starts in the file.
fn parse_assignment(text: &str, offset: usize) -> Result<(Variable, usize)> {
    let blank = |c| c == ' ' || c == '\t';
    let mut at = 0;
    if let Some(rest) = text.strip_prefix("export") {
        if rest.starts_with(blank) {
            at = "export".len() + blank_len(rest, blank);
        }
    }
    let line = &text[at..at + line_len(&text[at..])];
    let (key, _) = line
        .split_once('=')
        .ok_or_else(|| anyhow!("isn't KEY=value"))?;
    at += key.len() + 1;
    let key: Key = key
        .trim_end_matches(blank)
        .parse()
        .map_err(|e| anyhow!("doesn't start with a valid key: {e}"))?;
    at += blank_len(&text[at..], blank);

    let rest = &text[at..];
    let quoted = match rest.chars().next() {
        Some('\'') => rest[1..].split_once('\'').map(|(value, _)| {
            let len = value.len() + 2;
            (value.to_owned(), len)
        }),
        Some('"') => unescape(&rest[1..]).map(|(value, len)| (value, len + 1)),
        _ => {
            let line = &rest[..line_len(rest)];
            // A comment needs a space in front, so `#` can be part of a value.
            let comment = line
                .match_indices('#')
                .map(|(i, _)| i)
                .find(|i| text[..at + i].ends_with(blank));
            let value = line[..comment.unwrap_or(line.len())].trim_end();
            Some((value.to_owned(), value.len()))
        }
    };
    let (value, len) = quoted.ok_or_else(|| anyhow!("starts a quote that never ends"))?;
    if value.contains('\0') {
        bail!("has a NUL character, which no environment variable can hold");
    }
    let end = at + len;
    let after = &text[end..end + line_len(&text[end..])];
    if !after.trim().is_empty() && !after.trim_start().starts_with('#') {
        bail!("goes on after the closing quote");
    }
    let variable = Variable {
        key,
        value,
        span: offset + at..offset + end,
    };
    Ok((variable, end + after.len()))
}

/// Reads up to the closing `"`. Returns the value and how long it is in the file, quote included.
fn unescape(text: &str) -> Option<(String, usize)> {
    let mut value = String::new();
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((value, at + 1)),
            '\\' => match chars.next()?.1 {
                'n' => value.push('\n'),
                'r' => value.push('\r'),
                't' => value.push('\t'),
                c @ ('\\' | '"' | '$') => value.push(c),
                other => value.extend(['\\', other]),
            },
            c => value.push(c),
        }
    }
    None
}

/// `text` with `key` set to `value`, and everything else as it was.
pub fn with_variable(text: &str, key: &Key, value: &str) -> Result<String> {
    let old = parse(text)?.into_iter().rfind(|v| v.key == *key);
    let quoted = quote(value);
    if let Some(Variable { span, .. }) = old {
        return Ok([&text[..span.start], &quoted, &text[span.end..]].concat());
    }
    let newline = if text.is_empty() || text.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    Ok(format!("{text}{newline}{key}={quoted}\n"))
}

fn quote(value: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./:@%+,=".contains(c);
    if value.chars().all(plain) {
        value.to_owned()
    } else if !value.contains('\'') {
        format!("'{value}'")
    } else {
        let mut quoted = String::from("\"");
        for c in value.chars() {
            match c {
                '\n' => quoted.push_str("\\n"),
                '\r' => quoted.push_str("\\r"),
                '\\' | '"' | '$' => quoted.extend(['\\', c]),
                c => quoted.push(c),
            }
        }
        quoted + "\""
    }
}

fn blank_len(text: &str, blank: impl Fn(char) -> bool) -> usize {
    text.len() - text.trim_start_matches(blank).len()
}

fn line_at(text: &str, at: usize) -> usize {
    1 + text[..at].matches('\n').count()
}

/// Without the line break.
fn line_len(text: &str) -> usize {
    text.find('\n').unwrap_or(text.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(text: &str) -> Vec<(String, String)> {
        let variables = parse(text).unwrap();
        variables
            .into_iter()
            .map(|v| (v.key.to_string(), v.value))
            .collect()
    }

    #[track_caller]
    fn assert_value(line: &str, value: &str) {
        let text = format!("# first\n{line}\nLAST=1");
        let expected = [("A".into(), value.into()), ("LAST".into(), "1".into())];
        assert_eq!(pairs(&text), expected, "{line:?}");
    }

    #[test]
    fn values_are_read_as_usual_in_env_files() {
        for (line, value) in [
            ("A=1", "1"),
            ("  export A = some words  ", "some words"),
            ("A=", ""),
            ("A=1 # why", "1"),
            ("A= # why", ""),
            ("A=#fff#", "#fff#"),
            ("A=x=y==", "x=y=="),
            ("A=it's", "it's"),
            ("A=ñandú\r", "ñandú"),
            (r"A=C:\new", r"C:\new"),
            ("A='  $B \\n \" # ' # why", "  $B \\n \" # "),
            (r#"A="a\n\t\"\\ \$B \d 'q'" "#, "a\n\t\"\\ $B \\d 'q'"),
            ("A='one\ntwo=2\n'", "one\ntwo=2\n"),
            ("A=\"one\n# two\"", "one\n# two"),
        ] {
            assert_value(line, value);
        }
        assert_eq!(pairs("\u{feff}A=1\r\n\r\nB=2").len(), 2);
        assert!(pairs("\n # nothing\n").is_empty());
    }

    #[test]
    fn errors_give_the_line_but_not_its_content() {
        for bad in [
            "hunter2",
            "export hunter2",
            "hunter2 x=1",
            "2hunter2=1",
            "=hunter2",
            "A='hunter2",
            "A=\"hunter2\\\"",
            "A='x' hunter2",
            "A=hunter2\0",
        ] {
            let error = parse(&format!("OK=1\n\n{bad}\n")).err().unwrap();
            let error = format!("{error:#}");
            assert!(error.contains("Line 3"), "{bad:?}: {error}");
            assert!(!error.contains("hunter2"), "{bad:?}: {error}");
        }
    }

    #[test]
    fn any_value_can_be_set_and_read_again() {
        let key: Key = "NEW".parse().unwrap();
        for value in [
            "plain-1.2/x=",
            "",
            " spaces ",
            "#x",
            "it's",
            "\"",
            r#"it's "all" $HOME \n \"#,
            "-----BEGIN-----\nab+/=\n-----END-----\n",
            "it's\r\n\ttwo lines",
            "ñ\u{1b}[0m",
        ] {
            for before in [
                "",
                "A=1",
                "# c\nA=1\n",
                "A=1\r\nexport NEW='o\nld' # why\r\nB=2",
            ] {
                let text = with_variable(before, &key, value).unwrap();
                let mut expected = pairs(before);
                match expected.iter_mut().find(|(key, _)| key == "NEW") {
                    Some((_, old)) => *old = value.into(),
                    None => expected.push(("NEW".into(), value.into())),
                }
                assert_eq!(pairs(&text), expected, "{value:?} into {before:?}");
            }
        }
        let text = with_variable("A=1\r\nexport NEW='old' # why\r\nB=2", &key, "x").unwrap();
        assert_eq!(text, "A=1\r\nexport NEW=x # why\r\nB=2");
        let twice = with_variable("NEW=1\nNEW=2\n", &key, "3").unwrap();
        assert_eq!(twice, "NEW=1\nNEW=3\n");
    }
}
