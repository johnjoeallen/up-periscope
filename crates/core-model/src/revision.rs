use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ObjectIdError {
    #[error("object id must be 40 (SHA-1) or 64 (SHA-256) hex characters, got {0} characters")]
    Length(usize),
    #[error("object id must be lowercase hexadecimal")]
    NotHex,
}

fn validate(s: &str) -> Result<(), ObjectIdError> {
    if s.len() != 40 && s.len() != 64 {
        return Err(ObjectIdError::Length(s.len()));
    }
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ObjectIdError::NotHex);
    }
    Ok(())
}

macro_rules! object_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = ObjectIdError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                validate(s)?;
                Ok(Self(s.to_owned()))
            }
        }

        impl TryFrom<String> for $name {
            type Error = ObjectIdError;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                validate(&s)?;
                Ok(Self(s))
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

object_id!(
    /// A full, immutable Git commit object id. Abbreviated ids and ref names
    /// are rejected: an analysis must be pinned to exactly one commit (P1§4).
    CommitSha
);
object_id!(
    /// A full Git tree object id, used for prospective merge trees.
    TreeHash
);

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "8fa20d1a2b3c4d5e6f708192a3b4c5d6e7f80912";

    #[test]
    fn accepts_full_ids() {
        assert!(SHA.parse::<CommitSha>().is_ok());
        assert!("a".repeat(64).parse::<CommitSha>().is_ok());
    }

    #[test]
    fn rejects_abbreviated_and_refs() {
        assert_eq!(
            "8fa20d1".parse::<CommitSha>(),
            Err(ObjectIdError::Length(7))
        );
        assert!("main".parse::<CommitSha>().is_err());
        assert!("HEAD".parse::<CommitSha>().is_err());
    }

    #[test]
    fn rejects_uppercase_and_non_hex() {
        assert_eq!(
            SHA.to_uppercase().parse::<CommitSha>(),
            Err(ObjectIdError::NotHex)
        );
        assert_eq!(
            "g".repeat(40).parse::<CommitSha>(),
            Err(ObjectIdError::NotHex)
        );
    }

    #[test]
    fn serde_validates() {
        let ok: CommitSha = serde_json::from_str(&format!("\"{SHA}\"")).unwrap();
        assert_eq!(ok.as_str(), SHA);
        assert!(serde_json::from_str::<CommitSha>("\"main\"").is_err());
    }
}
