//! What the vault knows about a key apart from its value, so that people and agents can tell
//! which one they need.

use anyhow::{bail, Context, Error, Result};
use jiff::{civil::Date, ZonedDateTime};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

const WARN_DAYS_BEFORE: i32 = 14;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyInfo {
    /// What the key is for. Never blank.
    pub description: String,
    pub account: Option<String>,
    /// What the key can do.
    pub access: Option<String>,
    /// The environment, repo or host it works for.
    pub applies_to: Option<String>,
    /// The last day on which it works.
    pub expires: Option<Date>,
    pub tags: Vec<String>,
}

/// The parts of a [`KeyInfo`] to set. The others stay as they are.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InfoChange {
    pub description: Option<String>,
    /// Blank removes it, as with `access` and `applies_to`.
    pub account: Option<String>,
    pub access: Option<String>,
    pub applies_to: Option<String>,
    pub expires: Option<Expiry>,
    /// Replaces all tags.
    pub tags: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Expiry {
    Never,
    On(Date),
}

impl FromStr for Expiry {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        if text == "never" {
            return Ok(Self::Never);
        }
        let date = Date::strptime("%Y-%m-%d", text)
            .ok()
            .context("an expiry date is given as YYYY-MM-DD, or `never`")?;
        Ok(Self::On(date))
    }
}

impl InfoChange {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Fails if that leaves the key without a description.
    pub fn apply(&self, old: Option<&KeyInfo>) -> Result<KeyInfo> {
        let set = |new: &Option<String>, old: Option<&String>| {
            let text = new.as_ref().or(old)?.trim();
            (!text.is_empty()).then(|| text.to_owned())
        };
        let Some(description) = set(&self.description, old.map(|old| &old.description)) else {
            bail!("A key needs a description of what it is for");
        };
        Ok(KeyInfo {
            description,
            account: set(&self.account, old.and_then(|old| old.account.as_ref())),
            access: set(&self.access, old.and_then(|old| old.access.as_ref())),
            applies_to: set(
                &self.applies_to,
                old.and_then(|old| old.applies_to.as_ref()),
            ),
            expires: match self.expires {
                Some(Expiry::On(date)) => Some(date),
                Some(Expiry::Never) => None,
                None => old.and_then(|old| old.expires),
            },
            tags: match &self.tags {
                Some(tags) => {
                    let tags = tags.iter().map(|tag| tag.trim());
                    let tags = tags.filter(|tag| !tag.is_empty());
                    tags.map(str::to_owned).collect()
                }
                None => old.map(|old| old.tags.clone()).unwrap_or_default(),
            },
        })
    }
}

impl KeyInfo {
    /// Something like "expired on 2027-03-01", if it is time to replace the key.
    pub fn expiry_warning(&self) -> Option<String> {
        expiry_warning(self.expires?, ZonedDateTime::now().date())
    }
}

fn expiry_warning(expires: Date, today: Date) -> Option<String> {
    let days = (expires - today).get_days();
    match days {
        ..0 => Some(format!("expired on {expires}")),
        0 => Some(format!("expires today, {expires}")),
        1 => Some(format!("expires tomorrow, {expires}")),
        2..=WARN_DAYS_BEFORE => Some(format!("expires in {days} days, on {expires}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(text: &str) -> Date {
        match text.parse().unwrap() {
            Expiry::On(date) => date,
            Expiry::Never => panic!(),
        }
    }

    #[test]
    fn warnings_start_two_weeks_before_and_do_not_stop() {
        let warning = |expires| expiry_warning(date(expires), date("2026-12-22"));
        assert_eq!(warning("2027-01-06"), None);
        assert_eq!(
            warning("2027-01-05").unwrap(),
            "expires in 14 days, on 2027-01-05"
        );
        assert_eq!(
            warning("2026-12-23").unwrap(),
            "expires tomorrow, 2026-12-23"
        );
        assert_eq!(warning("2026-12-22").unwrap(), "expires today, 2026-12-22");
        assert_eq!(warning("2026-12-21").unwrap(), "expired on 2026-12-21");
        assert_eq!(warning("1999-01-01").unwrap(), "expired on 1999-01-01");
    }

    #[test]
    fn dates_that_do_not_exist_are_rejected() {
        for bad in ["2027-02-29", "2027-13-01", "01/03/2027", "tomorrow", ""] {
            assert!(bad.parse::<Expiry>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_change_keeps_the_rest_and_can_remove_all_but_the_description() {
        let old = InfoChange {
            description: Some(" releases ".into()),
            account: Some("nico".into()),
            expires: Some(Expiry::On(date("2027-03-01"))),
            tags: Some(vec!["ci".into(), " ".into()]),
            ..Default::default()
        };
        let old = old.apply(None).unwrap();
        assert_eq!(old.description, "releases");
        assert_eq!(old.tags, ["ci"]);

        assert_eq!(InfoChange::default().apply(Some(&old)).unwrap(), old);
        let bare = InfoChange {
            account: Some(String::new()),
            expires: Some(Expiry::Never),
            tags: Some(vec![]),
            ..Default::default()
        };
        let bare = bare.apply(Some(&old)).unwrap();
        assert_eq!(bare.description, "releases");
        assert_eq!((bare.account, bare.expires), (None, None));
        assert!(bare.tags.is_empty());

        let blank = InfoChange {
            description: Some(" \n".into()),
            ..Default::default()
        };
        assert!(blank.apply(Some(&old)).is_err());
        assert!(InfoChange::default().apply(None).is_err());
    }
}
