//! Vault targets for fixtures that create a private home and, when supported,
//! its first shared vault. Keep the test matrix independent of production enumeration.

pub fn vaults() -> impl Iterator<Item = serde_json::Value> {
    [
        serde_json::json!("private"),
        #[cfg(feature = "networked")]
        serde_json::json!({"shared": 0}),
    ]
    .into_iter()
}
