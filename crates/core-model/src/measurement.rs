use serde::{Deserialize, Serialize};

/// A measured value that may be unavailable. "Unavailable" is never zero
/// (P1§10, P1§13): missing coverage must not look like good or bad coverage.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Measurement<T> {
    Value(T),
    Unavailable,
}

impl<T> Measurement<T> {
    #[must_use]
    pub const fn value(&self) -> Option<&T> {
        match self {
            Self::Value(v) => Some(v),
            Self::Unavailable => None,
        }
    }

    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Value(_))
    }
}

impl<T> From<Option<T>> for Measurement<T> {
    fn from(o: Option<T>) -> Self {
        o.map_or(Self::Unavailable, Self::Value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_is_not_zero() {
        assert_ne!(Measurement::Value(0.0_f64), Measurement::Unavailable);
        assert_eq!(Measurement::<f64>::Unavailable.value(), None);
    }

    #[test]
    fn serialises_distinctly() {
        let zero = serde_json::to_string(&Measurement::Value(0)).unwrap();
        let none = serde_json::to_string(&Measurement::<i32>::Unavailable).unwrap();
        assert_ne!(zero, none);
    }
}
