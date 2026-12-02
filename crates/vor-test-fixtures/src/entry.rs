//! Entry documents for tests, in the one shape an entry is written:
//! `{"fields":[{"name","kind","value"}],"files":[]}`.

/// A draft or document of `fields`, each one secret, in order. A value is
/// any JSON a draft takes for a typed field: text, or `{"entered": slot}`.
#[must_use]
pub fn secret<'a>(
    fields: impl IntoIterator<Item = (&'a str, serde_json::Value)>,
) -> serde_json::Value {
    with_kind("secret", fields)
}

/// A draft or document of `fields`, each one plain, in order.
#[must_use]
pub fn plain<'a>(
    fields: impl IntoIterator<Item = (&'a str, serde_json::Value)>,
) -> serde_json::Value {
    with_kind("plain", fields)
}

/// A draft or document of text `fields`, each one secret, in order.
#[must_use]
pub fn secret_text(fields: &[(&str, &str)]) -> serde_json::Value {
    secret(
        fields
            .iter()
            .map(|(name, value)| (*name, serde_json::json!(value))),
    )
}

fn with_kind<'a>(
    kind: &str,
    fields: impl IntoIterator<Item = (&'a str, serde_json::Value)>,
) -> serde_json::Value {
    serde_json::json!({
        "fields": fields
            .into_iter()
            .map(|(name, value)| serde_json::json!({"name": name, "kind": kind, "value": value}))
            .collect::<Vec<_>>(),
        "files": [],
    })
}

/// `value` as a draft: an object of text fields becomes those fields, each
/// secret, in name order; a draft already in the field-list shape is kept.
#[must_use]
pub fn from_flat(value: &serde_json::Value) -> serde_json::Value {
    match value.as_object() {
        Some(object) if !object.contains_key("fields") => secret(
            object
                .iter()
                .map(|(name, value)| (name.as_str(), value.clone())),
        ),
        _ => value.clone(),
    }
}
