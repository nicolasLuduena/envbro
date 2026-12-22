//! The recovery key: a code for the user to write down, which opens the vault as the passphrase does.
//!
//! It has 31 random characters, which is 140 bits, and 4 that are a checksum. So envbro can tell a
//! typing mistake from the recovery key of another vault, and without looking at the vault.

use crate::security::random_bytes;
use anyhow::{bail, Result};
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};
use zeroize::Zeroizing;

/// Nothing here looks like something else that is here, also in handwriting: there is no 0, 1, A, B,
/// E, G, I, L, O, Q, S, U or Z. Without vowels there are no words, either.
const ALPHABET: &[u8; 23] = b"23456789CDFHJKMNPRTVWXY";
const RANDOM_LEN: usize = 31;
const CHECKSUM_LEN: usize = 4;
const LEN: usize = RANDOM_LEN + CHECKSUM_LEN;
const GROUP_LEN: usize = 5;
/// The code is a number in base 23, and a valid one leaves a remainder of 1, as an IBAN does. This is
/// the largest prime below 23^4 for which one or two wrong characters are always noticed, wherever
/// they are. Of all other mistakes, one in 279817 isn't.
const MODULUS: u32 = 279_817;

/// Upper case and without separators. Wiped when it is dropped.
pub struct RecoveryKey(Zeroizing<String>);

impl RecoveryKey {
    pub fn generate() -> Self {
        let mut code = Zeroizing::new(String::with_capacity(LEN));
        while code.len() < RANDOM_LEN {
            let bytes = Zeroizing::new(random_bytes::<64>());
            // Others would make some characters more likely than the rest.
            let unbiased = bytes
                .iter()
                .filter(|byte| usize::from(**byte) < 256 / ALPHABET.len() * ALPHABET.len());
            for byte in unbiased.take(RANDOM_LEN - code.len()) {
                code.push(char::from(ALPHABET[usize::from(*byte) % ALPHABET.len()]));
            }
        }
        let shifted = (0..CHECKSUM_LEN).fold(remainder(&code), |rest, _| append(rest, 0));
        let mut checksum = (MODULUS + 1 - shifted) % MODULUS;
        for place in (0..CHECKSUM_LEN as u32).rev() {
            let value = (ALPHABET.len() as u32).pow(place);
            code.push(char::from(ALPHABET[(checksum / value) as usize]));
            checksum %= value;
        }
        Self(code)
    }

    /// Takes it in lower case too, and with or without separators, also those that a document or a
    /// web page makes of them.
    pub fn parse(typed: &str) -> Result<Self> {
        let mut code = Zeroizing::new(String::with_capacity(LEN));
        let mut is_valid = true;
        for c in typed.chars().filter(|c| !is_separator(*c)) {
            let c = c.to_ascii_uppercase();
            is_valid &= code.len() < LEN && value_of(c).is_some();
            if !is_valid {
                break;
            }
            code.push(c);
        }
        if !is_valid || code.len() != LEN || remainder(&code) != 1 {
            bail!(
                "The recovery key is mistyped. It has {} groups of {GROUP_LEN} letters and digits, \
                 and never 0, 1, A, B, E, G, I, L, O, Q, S, U or Z. Compare them and try again",
                LEN / GROUP_LEN
            );
        }
        Ok(Self(code))
    }

    /// As it is shown.
    pub fn grouped(&self) -> Zeroizing<String> {
        let mut grouped = Zeroizing::new(String::with_capacity(LEN + LEN / GROUP_LEN));
        for (n, c) in self.0.chars().enumerate() {
            if n > 0 && n % GROUP_LEN == 0 {
                grouped.push('-');
            }
            grouped.push(c);
        }
        grouped
    }

    pub fn last_group(&self) -> &str {
        &self.0[LEN - GROUP_LEN..]
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// Dashes, spaces and characters that nobody sees.
fn is_separator(c: char) -> bool {
    use GeneralCategory::{DashPunctuation, Format};
    // The minus sign is a mathematical symbol.
    c.is_whitespace() || c == '\u{2212}' || matches!(c.general_category(), DashPunctuation | Format)
}

fn value_of(c: char) -> Option<u32> {
    let at = ALPHABET.iter().position(|known| char::from(*known) == c)?;
    u32::try_from(at).ok()
}

/// What `code`, which has only characters of the alphabet, leaves when divided by the modulus.
fn remainder(code: &str) -> u32 {
    code.chars().filter_map(value_of).fold(0, append)
}

fn append(remainder: u32, value: u32) -> u32 {
    (remainder * ALPHABET.len() as u32 + value) % MODULUS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_key_can_be_typed_in_any_spelling() {
        for _ in 0..200 {
            let key = RecoveryKey::generate();
            let shown = key.grouped();
            assert_eq!(shown.len(), 7 * 5 + 6);
            assert!(shown.ends_with(&format!("-{}", key.last_group())));
            let spaced = shown.replace('-', " ") + " ";
            let pasted = format!("\u{feff}\t{}\u{200b}\n", shown.replacen('-', "\u{2013}", 2));
            let pasted = pasted.replacen('-', "\u{a0}", 1).replace('-', "\u{2212}");
            for typed in [&*shown, &shown.to_lowercase(), &*key.0, &spaced, &pasted] {
                assert_eq!(*RecoveryKey::parse(typed).unwrap().0, *key.0);
            }
        }
    }

    /// Keys that users have written down have to stay valid. These were computed separately.
    #[test]
    fn the_form_never_changes() {
        for valid in [
            "22222-22222-22222-22222-22222-22222-22223",
            "23456-789CD-FHJKM-NPRTV-WXY23-45678-9YH3N",
        ] {
            assert!(RecoveryKey::parse(valid).is_ok(), "{valid}");
        }
    }

    /// What the user is told about a hidden answer.
    #[test]
    fn the_error_names_all_characters_that_never_occur() {
        let error = RecoveryKey::parse("").err().unwrap().to_string();
        let (_, named) = error.split_once("never ").unwrap();
        let named = named.split_once(". ").unwrap().0;
        for c in ('0'..='9').chain('A'..='Z') {
            let is_named = named.split([' ', ',']).any(|word| word == c.to_string());
            assert_eq!(is_named, value_of(c).is_none(), "{c}: {error}");
        }
    }

    /// Whatever the rest of the code is: a mistake changes the remainder by the same amount.
    #[test]
    fn one_or_two_wrong_characters_are_always_noticed() {
        let base = ALPHABET.len() as u32;
        let weights: Vec<u32> = (0..LEN)
            .scan(1, |weight, _| {
                let this = *weight;
                *weight = append(this, 0);
                Some(this)
            })
            .collect();
        // By how much one wrong character at this place can change the remainder.
        let changes = |weight: u32| {
            (1..base).flat_map(move |by| {
                let change = weight * by % MODULUS;
                [change, MODULUS - change]
            })
        };
        for (n, weight) in weights.iter().enumerate() {
            assert!(changes(*weight).all(|change| change % MODULUS != 0));
            let here: std::collections::HashSet<_> = changes(*weight).collect();
            for other in &weights[..n] {
                assert!(changes(*other).all(|change| !here.contains(&change)));
            }
        }
    }

    #[test]
    fn a_mistyped_key_is_not_repeated() {
        let key = RecoveryKey::generate().grouped();
        let longer = format!("{}2", *key);
        let foreign = key.replace('-', "_");
        for typed in ["", "-", &key[1..], &longer, &foreign, "ñandú 🦀"] {
            let error = RecoveryKey::parse(typed).err().unwrap().to_string();
            assert!(error.contains("mistyped"), "{typed}: {error}");
            assert!(typed.len() < 2 || !error.contains(typed), "{error}");
        }
    }
}
