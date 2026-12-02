//! What Tor keeps between uses of a vault's client, all of it in memory:
//! the guard and vanguard choices, which the vault seals so that they also
//! outlive the process, and everything else Arti keeps for one run.

use std::collections::HashMap;
use std::sync::Mutex;

/// Arti's state key for its entry guards.
const GUARDS: &str = "guards";
/// Arti's state key for its vanguards.
const VANGUARDS: &str = "vanguards";

/// The relays a vault's Tor client keeps choosing: its entry guards and its
/// vanguards. Arti's own records, opaque to Vor, absent until Arti first
/// writes them. Long-lived choices keep the client from eventually picking
/// a hostile guard; the vault seals them, and they never reach a file.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayChoices {
    guards: Option<String>,
    vanguards: Option<String>,
}

/// Sealed relay choices that do not decode.
#[derive(Debug, thiserror::Error)]
#[error("the saved Tor relay choices are not readable")]
pub struct UnreadableRelayChoices;

impl RelayChoices {
    /// The bytes the vault seals.
    ///
    /// # Panics
    /// Only if this type stops being JSON-serializable; its two optional
    /// string fields are always supported by the serializer.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("two optional strings always encode")
    }

    /// Relay choices from bytes `encode` made.
    ///
    /// # Errors
    /// Returns `UnreadableRelayChoices` for malformed JSON, invalid field
    /// types, unknown fields, or trailing non-whitespace bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, UnreadableRelayChoices> {
        serde_json::from_slice(bytes).map_err(|_| UnreadableRelayChoices)
    }

    /// Arti's guard record, if it wrote one.
    #[cfg(test)]
    pub(crate) fn guards(&self) -> Option<&str> {
        self.guards.as_deref()
    }

    /// These choices with every record Arti could not read dropped: Arti
    /// keeps each one as a JSON object, and refuses to start from anything
    /// else. A dropped record starts from fresh choices.
    fn readable(mut self) -> Self {
        let mut dropped = false;
        for record in [&mut self.guards, &mut self.vanguards] {
            let object = record.as_deref().is_none_or(|json| {
                matches!(
                    serde_json::from_str::<serde_json::Value>(json),
                    Ok(serde_json::Value::Object(_))
                )
            });
            if !object {
                *record = None;
                dropped = true;
            }
        }
        if dropped {
            tracing::warn!(
                target: "vor_network",
                "sealed Tor relay choices were unreadable; starting from fresh ones"
            );
        }
        self
    }

    /// The record Arti keeps under `key`, if this holds it.
    fn slot(&mut self, key: &str) -> Option<&mut Option<String>> {
        match key {
            GUARDS => Some(&mut self.guards),
            VANGUARDS => Some(&mut self.vanguards),
            _ => None,
        }
    }
}

/// The state store of one vault's Tor client. Arti reads and writes it in
/// place of files: relay choices are published to the vault as they change,
/// and every other record lasts only as long as the client.
#[derive(Debug)]
pub(crate) struct TorState {
    relays: tokio::sync::watch::Sender<RelayChoices>,
    run: Mutex<HashMap<String, String>>,
}

impl TorState {
    /// A store that starts from the relay choices the vault sealed, less
    /// any record Arti could not read.
    pub(crate) fn new(sealed: RelayChoices) -> Self {
        Self {
            relays: tokio::sync::watch::Sender::new(sealed.readable()),
            run: Mutex::new(HashMap::new()),
        }
    }

    /// The client's current relay choices, and each change to them.
    pub(crate) fn relay_choices(&self) -> tokio::sync::watch::Receiver<RelayChoices> {
        self.relays.subscribe()
    }

    fn run(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.run
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl tor_persist::JsonStore for TorState {
    fn load(&self, key: &str) -> std::io::Result<Option<String>> {
        let mut relays = self.relays.borrow().clone();
        Ok(match relays.slot(key) {
            Some(record) => record.take(),
            None => self.run().get(key).cloned(),
        })
    }

    fn store(&self, key: &str, json: String) -> std::io::Result<()> {
        match key {
            GUARDS | VANGUARDS => {
                // Mutate one record under the watch's write lock. Replacing a
                // snapshot could discard the other relay manager's update.
                self.relays.send_if_modified(|current| {
                    let record = current.slot(key).expect("known relay state key");
                    if record.as_ref() == Some(&json) {
                        return false;
                    }
                    *record = Some(json);
                    true
                });
            }
            _ => {
                self.run().insert(key.to_owned(), json);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tor_persist::JsonStore;

    #[test]
    fn relay_choices_round_trip_through_their_sealed_bytes() {
        let mut choices = RelayChoices::default();
        *choices.slot(GUARDS).unwrap() = Some(r#"{"default":{}}"#.to_owned());
        assert_eq!(RelayChoices::decode(&choices.encode()).unwrap(), choices);
        assert_eq!(
            RelayChoices::decode(&RelayChoices::default().encode()).unwrap(),
            RelayChoices::default()
        );
        assert!(RelayChoices::decode(b"{\"guards\":1}").is_err());
        assert!(RelayChoices::decode(b"{\"other\":null}").is_err());
    }

    #[test]
    fn concurrent_relay_updates_preserve_both_choices() {
        let state = TorState::new(RelayChoices::default());
        let round = std::sync::Barrier::new(3);
        let mut lost = Vec::new();
        std::thread::scope(|scope| {
            for key in [GUARDS, VANGUARDS] {
                let state = &state;
                let round = &round;
                scope.spawn(move || {
                    for generation in 0..256 {
                        round.wait();
                        state
                            .store(key, format!(r#"{{"generation":{generation}}}"#))
                            .unwrap();
                        round.wait();
                    }
                });
            }
            for generation in 0..256 {
                round.wait();
                round.wait();
                let expected = format!(r#"{{"generation":{generation}}}"#);
                for key in [GUARDS, VANGUARDS] {
                    if state.load(key).unwrap().as_deref() != Some(expected.as_str()) {
                        lost.push((generation, key));
                    }
                }
            }
        });
        assert!(lost.is_empty(), "relay updates lost: {lost:?}");
    }

    #[test]
    fn guards_and_vanguards_are_published_and_the_rest_stays_in_the_run() {
        let mut sealed = RelayChoices::default();
        *sealed.slot(GUARDS).unwrap() = Some(r#"{"g":1}"#.to_owned());
        let state = TorState::new(sealed);
        let mut changes = state.relay_choices();
        assert_eq!(state.load(GUARDS).unwrap().as_deref(), Some(r#"{"g":1}"#));
        assert_eq!(state.load(VANGUARDS).unwrap(), None);

        state.store("circuit_timeouts", "{}".to_owned()).unwrap();
        assert_eq!(
            state.load("circuit_timeouts").unwrap().as_deref(),
            Some("{}")
        );
        assert!(!changes.has_changed().unwrap(), "timeouts are not sealed");

        state.store(GUARDS, r#"{"g":1}"#.to_owned()).unwrap();
        assert!(!changes.has_changed().unwrap(), "an unchanged record");
        state.store(VANGUARDS, r#"{"v":2}"#.to_owned()).unwrap();
        assert!(changes.has_changed().unwrap());
        let published = changes.borrow_and_update().clone();
        assert_eq!(published.guards.as_deref(), Some(r#"{"g":1}"#));
        assert_eq!(published.vanguards.as_deref(), Some(r#"{"v":2}"#));
    }
}
