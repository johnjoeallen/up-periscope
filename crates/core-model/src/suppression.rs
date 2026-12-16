//! Suppressions, accepted findings and false positives (P1§8).
//!
//! A suppression says "this finding is known and deliberately not counted".
//! Every one carries who decided, why, when, until when and where it applies,
//! so a decision can be reviewed and does not outlive its justification.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{glob_matches, Category, Severity};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SuppressionError {
    #[error("invalid date {0:?}: expected YYYY-MM-DD")]
    BadDate(String),
    #[error("fingerprint {0:?} is not a finding fingerprint id (32 lowercase hex digits)")]
    BadFingerprint(String),
    #[error("a justification of at least {MIN_JUSTIFICATION} characters is required")]
    WeakJustification,
    #[error("an author is required")]
    NoAuthor,
    #[error("expiry {expires} is before creation {created}")]
    ExpiresBeforeCreated { created: Date, expires: Date },
    #[error("scope {0:?} is empty")]
    EmptyScope(String),
}

/// A justification shorter than this ("ok", "fine") is not a justification.
pub const MIN_JUSTIFICATION: usize = 10;

/// A calendar date in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Date {
    year: i32,
    month: u8,
    day: u8,
}

impl Date {
    /// # Errors
    /// Fails if the date does not exist.
    pub fn new(year: i32, month: u8, day: u8) -> Result<Self, SuppressionError> {
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let max = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => 0,
        };
        if day == 0 || day > max || !(1..=9999).contains(&year) {
            return Err(SuppressionError::BadDate(format!(
                "{year:04}-{month:02}-{day:02}"
            )));
        }
        Ok(Self { year, month, day })
    }

    /// Days since 1970-01-01, so two dates can be subtracted.
    #[must_use]
    pub fn days_since_epoch(self) -> i64 {
        // Howard Hinnant's days-from-civil algorithm.
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let m = i64::from(self.month);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// The UTC date of a Unix timestamp.
    #[must_use]
    pub fn from_unix_secs(secs: i64) -> Self {
        // Howard Hinnant's civil-from-days algorithm.
        let z = secs.div_euclid(86_400) + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
        let year = (yoe + era * 400 + i64::from(month <= 2)) as i32;
        Self { year, month, day }
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl FromStr for Date {
    type Err = SuppressionError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || SuppressionError::BadDate(s.to_owned());
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return Err(bad());
        }
        let n = |r: std::ops::Range<usize>| s[r].parse::<u32>().map_err(|_| bad());
        let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
        Self::new(
            i32::try_from(y).map_err(|_| bad())?,
            u8::try_from(m).map_err(|_| bad())?,
            u8::try_from(d).map_err(|_| bad())?,
        )
    }
}

impl From<Date> for String {
    fn from(d: Date) -> Self {
        d.to_string()
    }
}

impl TryFrom<String> for Date {
    type Error = SuppressionError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionStatus {
    /// A real finding the team accepts the risk of.
    Accepted,
    /// Not actually a problem.
    FalsePositive,
    /// Suppressed for another stated reason.
    Suppressed,
    /// Being reviewed; the finding still counts until a decision is made.
    UnderReview,
}

impl SuppressionStatus {
    /// Whether the finding is left out of the active counts.
    #[must_use]
    pub const fn removes_from_active(self) -> bool {
        !matches!(self, Self::UnderReview)
    }
}

/// Unknown fields are rejected: a misspelt `expires` must not silently mean
/// "never expires".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    /// The finding's fingerprint id (see `docs/fingerprints.md`).
    pub fingerprint: String,
    pub status: SuppressionStatus,
    pub justification: String,
    pub author: String,
    pub created: Date,
    /// Last day the suppression applies. `None` means it never expires, which
    /// reports show.
    #[serde(default)]
    pub expires: Option<Date>,
    /// A path glob limiting where it applies. `None` means anywhere the
    /// fingerprint occurs.
    #[serde(default)]
    pub scope: Option<String>,
}

impl Suppression {
    /// # Errors
    /// Fails if a required part is missing or inconsistent.
    pub fn validate(&self) -> Result<(), SuppressionError> {
        let fp = &self.fingerprint;
        if fp.len() != 32 || !fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(SuppressionError::BadFingerprint(fp.clone()));
        }
        if self.justification.trim().chars().count() < MIN_JUSTIFICATION {
            return Err(SuppressionError::WeakJustification);
        }
        if self.author.trim().is_empty() {
            return Err(SuppressionError::NoAuthor);
        }
        if let Some(e) = self.expires {
            if e < self.created {
                return Err(SuppressionError::ExpiresBeforeCreated {
                    created: self.created,
                    expires: e,
                });
            }
        }
        if let Some(s) = &self.scope {
            if s.trim().is_empty() {
                return Err(SuppressionError::EmptyScope(s.clone()));
            }
        }
        Ok(())
    }

    /// Expired once `today` is after the last day.
    #[must_use]
    pub fn is_expired(&self, today: Date) -> bool {
        self.expires.is_some_and(|e| today > e)
    }

    #[must_use]
    pub fn covers_path(&self, path: &str) -> bool {
        self.scope.as_deref().is_none_or(|g| glob_matches(g, path))
    }
}

/// What policy allows to be suppressed (P1§8). Resolved from the policies in
/// force; the default allows everything, which is what a scan with no policy
/// gets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SuppressionLimits {
    /// Every suppression must say when it ends.
    pub require_expiry: bool,
    /// The longest a suppression may run, from its creation date. Implies an
    /// expiry is required.
    pub max_lifetime_days: Option<u32>,
    /// Findings in these categories cannot be suppressed.
    pub forbidden_categories: Vec<Category>,
    /// Findings of these severities cannot be suppressed.
    pub forbidden_severities: Vec<Severity>,
}

impl SuppressionLimits {
    /// Whether anything is restricted.
    #[must_use]
    pub fn is_unrestricted(&self) -> bool {
        *self == Self::default()
    }

    /// Why `s` may not be applied, or `Ok` if policy allows it. `finding` is
    /// the category and severity of the finding it would hide; without it only
    /// the limits that do not depend on the finding are checked.
    ///
    /// # Errors
    /// The reason, in words a person can act on.
    pub fn check(
        &self,
        s: &Suppression,
        finding: Option<(Category, Severity)>,
    ) -> Result<(), String> {
        if let Some((category, severity)) = finding {
            if self.forbidden_categories.contains(&category) {
                return Err(format!(
                    "policy does not allow {category:?} findings to be suppressed"
                ));
            }
            if self.forbidden_severities.contains(&severity) {
                return Err(format!(
                    "policy does not allow {severity:?} findings to be suppressed"
                ));
            }
        }
        match (s.expires, self.max_lifetime_days) {
            (None, Some(max)) => Err(format!(
                "policy requires an expiry, at most {max} days after creation"
            )),
            (None, None) if self.require_expiry => Err("policy requires an expiry".to_owned()),
            (Some(e), Some(max))
                if e.days_since_epoch() - s.created.days_since_epoch() > i64::from(max) =>
            {
                Err(format!(
                    "expires {e}, which is more than the {max} days policy allows after {}",
                    s.created
                ))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s() -> Suppression {
        Suppression {
            fingerprint: "0123456789abcdef0123456789abcdef".into(),
            status: SuppressionStatus::Accepted,
            justification: "legacy parser, tracked in JIRA-1".into(),
            author: "ann".into(),
            created: "2026-01-10".parse().unwrap(),
            expires: Some("2026-06-30".parse().unwrap()),
            scope: None,
        }
    }

    #[test]
    fn dates_parse_print_and_order() {
        let d: Date = "2024-02-29".parse().unwrap();
        assert_eq!(d.to_string(), "2024-02-29");
        assert!("2023-02-29".parse::<Date>().is_err());
        for bad in [
            "2024-13-01",
            "2024-1-01",
            "24-01-01",
            "2024/01/01",
            "2024-01-1x",
            "",
            "2024-00-10",
        ] {
            assert!(bad.parse::<Date>().is_err(), "{bad}");
        }
        assert!("2026-01-09".parse::<Date>().unwrap() < "2026-01-10".parse::<Date>().unwrap());
        assert!("2026-02-01".parse::<Date>().unwrap() > "2025-12-31".parse::<Date>().unwrap());
    }

    #[test]
    fn unix_time_converts_to_utc_dates() {
        assert_eq!(Date::from_unix_secs(0).to_string(), "1970-01-01");
        assert_eq!(Date::from_unix_secs(86_399).to_string(), "1970-01-01");
        assert_eq!(Date::from_unix_secs(86_400).to_string(), "1970-01-02");
        assert_eq!(Date::from_unix_secs(951_782_400).to_string(), "2000-02-29");
        assert_eq!(
            Date::from_unix_secs(1_709_164_800).to_string(),
            "2024-02-29"
        );
        assert_eq!(Date::from_unix_secs(-1).to_string(), "1969-12-31");
    }

    #[test]
    fn a_complete_suppression_is_valid() {
        assert_eq!(s().validate(), Ok(()));
    }

    #[test]
    fn missing_or_weak_parts_are_rejected() {
        let mut x = s();
        x.justification = "ok".into();
        assert_eq!(x.validate(), Err(SuppressionError::WeakJustification));
        x.justification = "          ".into();
        assert_eq!(x.validate(), Err(SuppressionError::WeakJustification));
        let mut x = s();
        x.author = " ".into();
        assert_eq!(x.validate(), Err(SuppressionError::NoAuthor));
        let mut x = s();
        x.fingerprint = "ABC".into();
        assert!(matches!(
            x.validate(),
            Err(SuppressionError::BadFingerprint(_))
        ));
        let mut x = s();
        x.fingerprint = "0123456789ABCDEF0123456789abcdef".into();
        assert!(
            matches!(x.validate(), Err(SuppressionError::BadFingerprint(_))),
            "uppercase"
        );
        let mut x = s();
        x.expires = Some("2025-01-01".parse().unwrap());
        assert!(matches!(
            x.validate(),
            Err(SuppressionError::ExpiresBeforeCreated { .. })
        ));
        let mut x = s();
        x.scope = Some("  ".into());
        assert!(matches!(x.validate(), Err(SuppressionError::EmptyScope(_))));
    }

    #[test]
    fn expiry_includes_the_last_day() {
        let x = s();
        assert!(!x.is_expired("2026-06-30".parse().unwrap()));
        assert!(x.is_expired("2026-07-01".parse().unwrap()));
        let mut forever = s();
        forever.expires = None;
        assert!(!forever.is_expired("2099-01-01".parse().unwrap()));
    }

    #[test]
    fn scope_limits_where_it_applies() {
        let mut x = s();
        assert!(x.covers_path("anything/at/all.py"));
        x.scope = Some("legacy/*".into());
        assert!(x.covers_path("legacy/a/b.py"));
        assert!(!x.covers_path("src/a.py"));
    }

    #[test]
    fn json_round_trip_and_unknown_fields_are_refused() {
        let j = serde_json::to_string(&s()).unwrap();
        assert!(j.contains("\"created\":\"2026-01-10\""));
        assert_eq!(serde_json::from_str::<Suppression>(&j).unwrap(), s());
        let typo = j.replace("expires", "expiry");
        assert!(
            serde_json::from_str::<Suppression>(&typo).is_err(),
            "a typo must not mean 'never expires'"
        );
        assert!(serde_json::from_str::<Suppression>(&j.replace("2026-06-30", "soon")).is_err());
    }

    #[test]
    fn under_review_still_counts() {
        assert!(SuppressionStatus::Accepted.removes_from_active());
        assert!(SuppressionStatus::FalsePositive.removes_from_active());
        assert!(SuppressionStatus::Suppressed.removes_from_active());
        assert!(!SuppressionStatus::UnderReview.removes_from_active());
    }

    fn at(y: i32, m: u8, d: u8) -> Date {
        Date::new(y, m, d).unwrap()
    }

    #[test]
    fn days_between_dates_are_calendar_days() {
        assert_eq!(at(1970, 1, 1).days_since_epoch(), 0);
        assert_eq!(
            at(2000, 3, 1).days_since_epoch() - at(2000, 2, 28).days_since_epoch(),
            2,
            "leap year"
        );
        assert_eq!(
            at(2100, 3, 1).days_since_epoch() - at(2100, 2, 28).days_since_epoch(),
            1,
            "not a leap year"
        );
        assert_eq!(
            at(2027, 1, 1).days_since_epoch() - at(2026, 1, 1).days_since_epoch(),
            365
        );
        for secs in [0_i64, 86_400 * 20_000, 86_400 * 12_345 + 5] {
            let d = Date::from_unix_secs(secs);
            assert_eq!(d.days_since_epoch(), secs.div_euclid(86_400), "{d}");
        }
    }

    fn entry(created: Date, expires: Option<Date>) -> Suppression {
        Suppression {
            created,
            expires,
            ..s()
        }
    }

    #[test]
    fn limits_allow_everything_by_default() {
        let l = SuppressionLimits::default();
        assert!(l.is_unrestricted());
        let forever = entry(at(2026, 1, 1), None);
        assert_eq!(
            l.check(&forever, Some((Category::Secret, Severity::Critical))),
            Ok(())
        );
    }

    #[test]
    fn limits_forbid_categories_and_severities() {
        let l = SuppressionLimits {
            forbidden_categories: vec![Category::Secret],
            forbidden_severities: vec![Severity::Critical],
            ..SuppressionLimits::default()
        };
        let e = entry(at(2026, 1, 1), Some(at(2026, 2, 1)));
        assert!(l
            .check(&e, Some((Category::Secret, Severity::Low)))
            .unwrap_err()
            .contains("Secret"));
        assert!(l
            .check(&e, Some((Category::Bug, Severity::Critical)))
            .unwrap_err()
            .contains("Critical"));
        assert_eq!(l.check(&e, Some((Category::Bug, Severity::Low))), Ok(()));
        // Without the finding there is nothing to test the category against.
        assert_eq!(l.check(&e, None), Ok(()));
    }

    #[test]
    fn limits_require_an_expiry_and_cap_its_length() {
        let need = SuppressionLimits {
            require_expiry: true,
            ..SuppressionLimits::default()
        };
        assert!(need
            .check(&entry(at(2026, 1, 1), None), None)
            .unwrap_err()
            .contains("expiry"));
        assert_eq!(
            need.check(&entry(at(2026, 1, 1), Some(at(2099, 1, 1))), None),
            Ok(())
        );

        let capped = SuppressionLimits {
            max_lifetime_days: Some(90),
            ..SuppressionLimits::default()
        };
        assert!(capped
            .check(&entry(at(2026, 1, 1), None), None)
            .unwrap_err()
            .contains("90"));
        assert_eq!(
            capped.check(&entry(at(2026, 1, 1), Some(at(2026, 4, 1))), None),
            Ok(()),
            "90 days exactly"
        );
        assert!(capped
            .check(&entry(at(2026, 1, 1), Some(at(2026, 4, 2))), None)
            .unwrap_err()
            .contains("more than"));
    }
}
