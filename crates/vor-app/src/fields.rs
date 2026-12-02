//! What search looks for: entry names and plain field values.
use serde::Deserialize;

/// What to look for: non-empty text, at most 256 bytes, matched without
/// regard to case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query(String);
impl Query {
    pub const LONGEST: usize = 256;
    /// # Errors
    /// Returns [`crate::refusal::Refusal::SearchQuery`] if the trimmed input
    /// is empty or exceeds [`Self::LONGEST`] UTF-8 bytes.
    pub fn new(typed: &str) -> Result<Self, crate::refusal::Refusal> {
        let trimmed = typed.trim();
        if trimmed.is_empty() || trimmed.len() > Self::LONGEST {
            return Err(crate::refusal::Refusal::SearchQuery);
        }
        Ok(Self(trimmed.to_lowercase()))
    }
    /// Whether the entry's key path holds the query. Values are never searched.
    #[must_use]
    pub fn matches(&self, key: &str) -> bool {
        key.to_lowercase().contains(&self.0)
    }
}

pub(crate) fn decode_query<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Query, D::Error> {
    Query::new(&String::deserialize(decoder)?).map_err(crate::refusal::refuse)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn search_matches_entry_names_without_case() {
        assert!(Query::new("MAIL").unwrap().matches("Work/Mail"));
        assert!(!Query::new("bank").unwrap().matches("Work/Mail"));
    }

    #[test]
    fn an_empty_or_oversized_query_is_refused() {
        assert!(Query::new("  ").is_err());
        assert!(Query::new(&"a".repeat(257)).is_err());
        assert!(Query::new(&"a".repeat(256)).is_ok());
    }
}
