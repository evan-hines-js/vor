//! The retention period through the application's commands: a period is
//! a whole number of days decoded once at the boundary, the owner sees
//! what a period would remove before setting it, and setting it removes
//! what is already due at once, in the private vault and a shared one;
//! a shared vault's period is an approval the owner gives with a fresh
//! proof.
#[path = "support/topology.rs"]
mod topology;

use std::{sync::Arc, time::Duration};
use vor_app::{Application, Request};

const DAY: Duration = Duration::from_hours(24);

fn request(value: serde_json::Value) -> Result<Request, serde_json::Error> {
    serde_json::from_value(value)
}

struct Desk {
    _dir: tempfile::TempDir,
    app: Application,
    clock: Arc<vor_sim::Clock>,
}

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let clock = vor_test_fixtures::clock();
        let mut app = Application::new(
            dir.path().join("home"),
            vor_test_fixtures::provider(1801, "desk", &clock),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        let desk = Self {
            _dir: dir,
            app: {
                app.run(request(serde_json::json!({"kind": "create", "password": "pw"})).unwrap())
                    .unwrap();
                app
            },
            clock,
        };
        #[cfg(feature = "networked")]
        let desk = {
            let mut desk = desk;
            desk.run(serde_json::json!({"kind": "create_shared"}));
            desk
        };
        desk
    }

    /// Set `vault`'s retention period to `retention`, approving the plan a
    /// shared vault shows, as the owner does in Vor's secure window.
    fn set_retention(&mut self, vault: &serde_json::Value, retention: &serde_json::Value) {
        let reply = self.run(serde_json::json!({
            "kind": "set_retention", "vault": vault, "retention": retention,
        }));
        if reply["kind"] == "approval" {
            self.run(serde_json::json!({
                "kind": "approve", "plan": reply["approval"]["plan"], "password": "pw",
            }));
        }
    }

    fn run(&mut self, value: serde_json::Value) -> serde_json::Value {
        serde_json::to_value(self.app.run(request(value).unwrap()).unwrap()).unwrap()
    }

    fn revisions(&mut self, vault: &serde_json::Value, key: &str) -> serde_json::Value {
        let list = self.run(serde_json::json!({"kind": "list"}));
        let entries = if vault == "private" {
            &list["private"]["entries"]
        } else {
            &list["shared"][0]["entries"]
        };
        entries
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["key"] == key)
            .map_or_else(|| serde_json::json!([]), |row| row["revisions"].clone())
    }

    fn edit(&mut self, vault: &serde_json::Value, key: &str, times: u8) {
        for time in 0..times {
            let expected = self.revisions(vault, key);
            self.run(serde_json::json!({
                "kind": "set_value", "vault": vault, "key": key,
                "value": vor_test_fixtures::entry::secret_text(&[("password", &format!("pw {time}"))]), "expected": expected,
            }));
        }
    }

    fn kept(&mut self, vault: &serde_json::Value, key: &str) -> usize {
        self.run(serde_json::json!({"kind": "history", "vault": vault, "key": key}))["versions"]
            .as_array()
            .unwrap()
            .len()
    }
}

/// Whether `value` holds `key` with `expected` anywhere inside it.
#[cfg(feature = "networked")]
fn holds(value: &serde_json::Value, key: &str, expected: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.get(key) == Some(expected) || map.values().any(|value| holds(value, key, expected))
        }
        serde_json::Value::Array(values) => values.iter().any(|value| holds(value, key, expected)),
        _ => false,
    }
}

#[test]
fn a_period_outside_one_to_ten_years_of_days_never_decodes() {
    for days in [0, 3651, 70_000] {
        assert!(request(serde_json::json!({
            "kind": "set_retention", "vault": "private",
            "retention": {"kind": "days", "days": days},
        }))
        .is_err());
    }
    assert!(request(serde_json::json!({
        "kind": "set_retention", "vault": "private", "retention": {"kind": "forever"},
    }))
    .is_ok());
}

#[test]
fn set_retention_reports_what_it_removes_and_removes_it_at_once() {
    let mut desk = Desk::new();
    for vault in topology::vaults() {
        desk.edit(&vault, "Bank", 3);
    }
    assert!(desk.clock.advance(DAY * 31));
    let thirty = serde_json::json!({"kind": "days", "days": 30});
    for vault in topology::vaults() {
        let preview = desk.run(serde_json::json!({
            "kind": "retention_preview", "vault": vault, "retention": thirty,
        }));
        assert_eq!(preview["versions"], 2);
        assert_eq!(preview["entries"], 0);
        assert_eq!(desk.kept(&vault, "Bank"), 3);
        desk.set_retention(&vault, &thirty);
        assert_eq!(desk.kept(&vault, "Bank"), 1);
    }
    #[cfg(feature = "networked")]
    {
        let list = desk.run(serde_json::json!({"kind": "list"}));
        assert!(holds(&list, "retention", &thirty), "{list}");
    }
}
