//! The test's person compares the two displayed codes before approving,
//! on the device holding the vault's authority key.
use vor_app::{native_host::NativeHost, ReadRequest, SharedRef};

/// Approve the plan `reply` shows, as the person does in Vor's secure
/// window with the home's `password`; any other reply is the answer itself.
pub fn approve_shown(
    host: &NativeHost,
    reply: vor_app::Reply,
    password: &str,
) -> Result<vor_app::Reply, vor_app::AppError> {
    let shown = serde_json::to_value(&reply).unwrap();
    if shown["kind"] != "approval" {
        return Ok(reply);
    }
    host.execute(
        serde_json::from_value::<vor_app::Request>(serde_json::json!({
            "kind": "approve", "plan": shown["approval"]["plan"], "password": password,
        }))
        .unwrap(),
    )
}

/// Approve `joiner` in the owner's shared vault `shared`, with the owner's
/// home `password`, once a join code one of its joining vaults shows is one
/// waiting there for the owner's approval.
pub fn compare_and_approve(
    owner: &NativeHost,
    shared: SharedRef,
    joiner: &NativeHost,
    password: &str,
) -> bool {
    let Ok(list) = joiner.execute(ReadRequest::List {
        since: vor_app::Since::new(),
    }) else {
        return false;
    };
    let list = serde_json::to_value(list).unwrap();
    let codes: Vec<&str> = list["shared"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|part| part["join_code"].as_str())
        .collect();
    if codes.is_empty() {
        return false;
    }
    let Ok(members) = owner.execute(ReadRequest::Members { shared }) else {
        return false;
    };
    let members = serde_json::to_value(members).unwrap();
    let Some(awaiting) = members["membership"]["awaiting"].as_array() else {
        return false;
    };
    let Some(held) = awaiting.iter().find(|waiting| {
        waiting["kind"] == "join"
            && waiting["code"]
                .as_str()
                .is_some_and(|code| codes.contains(&code))
    }) else {
        return false;
    };
    owner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"mark_verified", "shared": shared, "device":held["device"],
            }))
            .unwrap(),
        )
        .and_then(|reply| approve_shown(owner, reply, password))
        .is_ok()
}
