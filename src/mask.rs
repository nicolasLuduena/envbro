//! Hides secret values in what a command prints.

use crate::escape::escaped;
use std::sync::Arc;

const MASK: &[u8] = b"***";
/// Shorter values are part of too many words, numbers and escape codes to be hidden everywhere.
const MIN_LEN: usize = 4;
/// Pieces of a value that were split by quotes. Longer, because they hide other text more easily.
const MIN_PIECE_LEN: usize = 8;
/// How many bytes of what may become a value [`Masker::peek`] shows.
const MAX_PEEK: usize = 3;

struct Pattern {
    bytes: Vec<u8>,
    /// Counts only where it stands alone, as in `PORT=80`.
    alone: bool,
}

/// What has to be hidden.
pub struct Patterns {
    all: Vec<Pattern>,
    /// Indices into `all` by first byte.
    starting_with: Vec<Vec<usize>>,
}

impl Patterns {
    pub fn new<'a>(values: impl IntoIterator<Item = &'a str>) -> Self {
        let mut found = vec![];
        for value in values {
            if value.trim().is_empty() {
                continue;
            }
            // Which characters are printable depends on the locale: all, those that Unicode has as
            // printable, or only ASCII.
            found.push(quoted(value, |_| true));
            found.push(quoted(value, |c| escaped(c).is_none()));
            found.push(quoted(value, |_| false));
            // At the start, a line break would hold back the end of every line.
            let value = value.trim_start_matches(['\r', '\n']);
            // A terminal ends lines with CRLF, whatever the command wrote.
            let unix = value.replace("\r\n", "\n");
            found.extend([value.to_owned(), unix.replace('\n', "\r\n"), unix]);
            // Commands print lines one by one, indented or with line numbers.
            let lines = value.lines().map(str::trim);
            found.extend(lines.filter(|l| l.len() >= MIN_LEN).map(str::to_owned));
            // In case the value is quoted in yet another way.
            let pieces = value.split(|c| c == '\'' || escaped(c).is_some());
            let pieces = pieces.map(str::trim);
            found.extend(
                pieces
                    .filter(|p| p.len() >= MIN_PIECE_LEN)
                    .map(str::to_owned),
            );
        }
        found.sort_unstable();
        found.dedup();

        let mut starting_with = vec![vec![]; 256];
        for (i, form) in found.iter().enumerate() {
            starting_with[usize::from(form.as_bytes()[0])].push(i);
        }
        let all = found
            .into_iter()
            .map(|form| Pattern {
                alone: form.len() < MIN_LEN,
                bytes: form.into_bytes(),
            })
            .collect();
        Self { all, starting_with }
    }
}

/// What GNU coreutils such as `printenv` print between the outer quotes if stdout is a terminal, so
/// that a shell can read it. `printable` is about characters outside of ASCII.
fn quoted(value: &str, printable: fn(char) -> bool) -> String {
    let mut quoted = String::new();
    // Inside of `$'...'`, which has the escapes.
    let mut escaping = false;
    for c in value.chars() {
        let as_it_is = !c.is_control() && (c.is_ascii() || printable(c));
        if c == '\'' {
            quoted += r"'\''";
            escaping = false;
        } else if as_it_is {
            if escaping {
                quoted += "''";
                escaping = false;
            }
            quoted.push(c);
        } else {
            if !escaping {
                quoted += "'$'";
                escaping = true;
            }
            match c {
                '\x07' => quoted += r"\a",
                '\x08' => quoted += r"\b",
                '\x0b' => quoted += r"\v",
                '\x0c' => quoted += r"\f",
                '\n' => quoted += r"\n",
                '\r' => quoted += r"\r",
                '\t' => quoted += r"\t",
                _ => {
                    for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                        quoted += &format!("\\{byte:03o}");
                    }
                }
            }
        }
    }
    quoted
}

/// Masks one stream, which arrives in pieces of any size.
pub struct Masker {
    patterns: Arc<Patterns>,
    /// The end of what arrived, held back because it may be the start of a value.
    held: Vec<u8>,
    /// The byte before `held`.
    before: Option<u8>,
    /// How many bytes of `held` need no more output, because they are masked or were peeked at.
    done: usize,
    peeked: bool,
}

impl Masker {
    pub fn new(patterns: Arc<Patterns>) -> Self {
        Self {
            patterns,
            held: vec![],
            before: None,
            done: 0,
            peeked: false,
        }
    }

    /// Returns what can be printed now.
    pub fn push(&mut self, piece: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(piece);
        self.advance(false)
    }

    /// Returns the rest, once nothing more arrives.
    pub fn finish(&mut self) -> Vec<u8> {
        self.advance(true)
    }

    /// For when a person may be waiting: also returns what is held back, as long as it gives away
    /// at most 3 bytes and a quarter of any value.
    pub fn peek(&mut self) -> Vec<u8> {
        let held = &self.held;
        let safe = |p: &Pattern| !p.bytes.starts_with(held) || p.bytes.len() >= 4 * held.len();
        if held.len() > MAX_PEEK
            || (self.done > 0 && !self.peeked)
            || !self.patterns.all.iter().all(safe)
        {
            return vec![];
        }
        let shown = held[self.done..].to_vec();
        self.done = held.len();
        self.peeked = true;
        shown
    }

    /// Every byte that is part of a value is hidden, also where values overlap.
    fn advance(&mut self, at_end: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.held.len());
        // Up to where everything is masked.
        let mut masked = if self.peeked { 0 } else { self.done };
        let mut at = 0;
        while at < self.held.len() {
            let (len, may_grow) = self.value_at(at, at_end);
            if len > 0 {
                if at >= masked {
                    out.extend(MASK);
                }
                masked = masked.max(at + len);
            }
            if may_grow {
                break;
            }
            if at >= masked.max(self.done) {
                out.push(self.held[at]);
            }
            at += 1;
        }
        self.peeked &= masked <= at && self.done > at;
        self.done = masked.max(self.done).saturating_sub(at);
        self.before = at.checked_sub(1).map(|i| self.held[i]).or(self.before);
        self.held.drain(..at);
        out
    }

    /// The length of the longest value that starts here, and whether more input could make it, or
    /// another one, longer.
    fn value_at(&self, at: usize, at_end: bool) -> (usize, bool) {
        let rest = &self.held[at..];
        let before = at.checked_sub(1).map(|i| self.held[i]).or(self.before);
        let mut longest = 0;
        let mut may_grow = false;
        for &i in &self.patterns.starting_with[usize::from(rest[0])] {
            let Pattern { bytes, alone } = &self.patterns.all[i];
            if *alone && !before.is_none_or(may_come_before) {
                continue;
            }
            if rest.starts_with(bytes) {
                match rest.get(bytes.len()) {
                    None if *alone && !at_end => may_grow = true,
                    Some(&next) if *alone && !may_come_after(next) => {}
                    _ => longest = longest.max(bytes.len()),
                }
            } else if !at_end && bytes.starts_with(rest) {
                may_grow = true;
            }
        }
        (longest, may_grow)
    }
}

/// Not the characters that come before numbers in escape codes, such as `[` and `;`.
fn may_come_before(byte: u8) -> bool {
    byte.is_ascii_whitespace() || b"\0=:\"',".contains(&byte)
}

fn may_come_after(byte: u8) -> bool {
    byte.is_ascii_whitespace() || b"\0\"',.)\x1b".contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker(values: &[&str]) -> Masker {
        Masker::new(Arc::new(Patterns::new(values.iter().copied())))
    }

    /// Masks `text` in one piece, byte by byte and in every two pieces, which all have to agree.
    #[track_caller]
    fn mask(values: &[&str], text: &str) -> String {
        let run = |pieces: &[&[u8]]| {
            let mut masker = masker(values);
            let mut out: Vec<u8> = pieces.iter().flat_map(|p| masker.push(p)).collect();
            out.extend(masker.finish());
            String::from_utf8(out).unwrap()
        };
        let whole = run(&[text.as_bytes()]);
        let bytes: Vec<_> = text.as_bytes().chunks(1).collect();
        assert_eq!(run(&bytes), whole, "byte by byte");
        for cut in 0..text.len() {
            let (a, b) = text.as_bytes().split_at(cut);
            assert_eq!(run(&[a, b]), whole, "cut at {cut}");
        }
        whole
    }

    #[test]
    fn values_are_masked_wherever_they_appear() {
        assert_eq!(mask(&["hunter2"], "a hunter2, xhunter2x"), "a ***, x***x");
        assert_eq!(mask(&["hunter2"], "hunter hunter"), "hunter hunter");
        assert_eq!(mask(&["aab!"], "aaab!aaa"), "a***aaa");
        assert_eq!(mask(&[""], "nothing"), "nothing");
    }

    #[test]
    fn nothing_is_left_of_values_that_overlap_or_contain_each_other() {
        assert_eq!(mask(&["abcd", "cdef"], "-abcdef-"), "-***-");
        assert_eq!(mask(&["abcd", "abcdefgh"], "abcdefgh abcdef"), "*** ***ef");
        assert_eq!(mask(&["bcde", "abcdefgh"], "abcdefgx"), "a***fgx");
        assert_eq!(mask(&["abab"], "ababab"), "***");
    }

    #[test]
    fn values_with_several_lines_are_masked_whole_and_line_by_line() {
        let key = "BEGIN\nabcdef\nxy\nEND KEY\n";
        assert_eq!(mask(&[key], &format!("<{key}>")), "<***>");
        let terminal = key.replace('\n', "\r\n");
        assert_eq!(mask(&[key], &format!("<{terminal}>")), "<***>");
        assert_eq!(mask(&[&terminal], &format!("<{key}>")), "<***>");
        assert_eq!(mask(&[key], "1: BEGIN\n2:  abcdef\n"), "1: ***\n2:  ***\n");
    }

    #[test]
    fn short_values_are_masked_only_where_they_stand_alone() {
        assert_eq!(mask(&["1"], "A=1\nB=\"1\" 1"), "A=***\nB=\"***\" ***");
        let text = "\x1b[1;31m2021-11-01 v1.1\x1b[0;1;1m x1 1x\x1b[1;1H";
        assert_eq!(mask(&["1"], text), text);
        assert_eq!(mask(&[" "], "a b"), "a b");
        assert_eq!(mask(&["80"], "PORT=80\080\0"), "PORT=***\0***\0");
    }

    #[test]
    fn values_quoted_for_a_shell_are_masked() {
        let text = r#"A='it'\''s-"hunter2'"#;
        assert_eq!(mask(&["it's-\"hunter2"], text), "A='***'");
        let text = r"A=''$'\t\033''hunter2'$'\303\261' B='it'";
        assert_eq!(mask(&["\t\x1bhunter2ñ"], text), "A='***' B='it'");
        // Not printable in any locale: a line separator, and one that doesn't exist.
        let text = r"A='hunter2é'$'\342\200\250\315\270''x'";
        assert_eq!(mask(&["hunter2é\u{2028}\u{378}x"], text), "A='***'");
        // Quoted in another way.
        let text = r#"A='it'"'"'s-"hunter2'"#;
        assert_eq!(mask(&["it's-\"hunter2"], text), r#"A='it'"'"'***'"#);
    }

    #[test]
    fn quoted_values_can_start_with_control_characters() {
        let text = r"''$'\n\t''hunter2' ''$'\r\n\033''hunter3'";
        let values = ["\n\thunter2", "\r\n\x1bhunter3"];
        assert_eq!(mask(&values, text), "'***' '***'");
    }

    #[test]
    fn parts_of_a_value_are_not_masked_in_other_text() {
        let text = "/usr/projects, what is";
        assert_eq!(mask(&["/home/josé/projects", "it's what"], text), text);
    }

    #[test]
    fn a_value_that_starts_with_a_line_break_does_not_hold_back_lines() {
        let mut masker = masker(&["\nhunter2", "\r\nx"]);
        assert_eq!(masker.push(b"ready\n"), b"ready\n");
        assert_eq!(masker.push(b"ready\r\n"), b"ready\r\n");
        assert_eq!(masker.push(b"\nhunter2 x "), b"\n*** *** ");
    }

    /// Against a much simpler way to do it, on all of the output at once.
    #[test]
    fn overlapping_values_in_any_pieces() {
        let mut state = 1u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as usize % below
        };
        for _ in 0..3000 {
            let mut word = |len: usize| -> String {
                let letters = (0..len).map(|_| ['a', 'b', 'c'][random(3)]);
                letters.collect()
            };
            let values = [word(4), word(5), word(7)];
            let text = word(40);
            let mut expected = String::new();
            let mut masked = 0;
            for at in 0..text.len() {
                let here = values.iter().filter(|v| text[at..].starts_with(*v));
                if let Some(len) = here.map(String::len).max() {
                    if at >= masked {
                        expected.push_str("***");
                    }
                    masked = masked.max(at + len);
                }
                if at >= masked {
                    expected.push_str(&text[at..=at]);
                }
            }

            let mut masker = masker(&values.each_ref().map(String::as_str));
            let mut out = vec![];
            let mut rest = text.as_bytes();
            while !rest.is_empty() {
                let (piece, after) = rest.split_at(1 + random(rest.len()));
                out.extend(masker.push(piece));
                rest = after;
            }
            out.extend(masker.finish());
            let out = String::from_utf8(out).unwrap();
            assert_eq!(out, expected, "{values:?} in {text}");
        }
    }

    /// A UTF-8 locale prints an accent as it is, whatever it belongs to.
    #[test]
    fn quoted_values_with_combining_marks_are_hidden() {
        let mut masker = masker(&["e\u{301}\tx\u{2028}y"]);
        let printed = "'e\u{301}'$'\\t''x'$'\\342\\200\\250''y'";
        assert_eq!(masker.push(printed.as_bytes()), b"'***'");
    }

    #[test]
    fn output_is_held_back_only_while_it_may_be_a_value() {
        let mut masker = masker(&["hunter2"]);
        assert_eq!(masker.push(b"Name: "), b"Name: ");
        assert_eq!(masker.push(b"hunt"), b"");
        assert_eq!(masker.push(b"!"), b"hunt!");
        assert_eq!(masker.push(b"hunter2"), b"***");
        assert_eq!(masker.push(b"hu"), b"");
        assert_eq!(masker.finish(), b"hu");
    }

    #[test]
    fn peeking_shows_the_start_of_a_word_but_never_much_of_a_value() {
        let mut typed = masker(&["hunter2-hunter2", "short"]);
        assert_eq!(typed.push(b"h"), b"");
        assert_eq!(typed.peek(), b"h");
        assert_eq!(typed.peek(), b"");
        assert_eq!(typed.push(b"u"), b"");
        assert_eq!(typed.peek(), b"u");
        assert_eq!(typed.push(b"rry"), b"rry");
        assert_eq!(typed.push(b"sh"), b"");
        assert_eq!(typed.peek(), b"");
        assert_eq!(typed.push(b"!"), b"sh!");

        assert_eq!(typed.push(b"hun"), b"");
        assert_eq!(typed.peek(), b"hun");
        assert_eq!(typed.push(b"ter2"), b"");
        assert_eq!(typed.peek(), b"");
        assert_eq!(typed.push(b"-hunter2."), b"***.");
        // What was held is complete, or not a value after all.
        assert_eq!(typed.push(b"hun"), b"");
        assert_eq!(typed.peek(), b"hun");
        assert_eq!(typed.push(b"ting"), b"ting");
    }
}
