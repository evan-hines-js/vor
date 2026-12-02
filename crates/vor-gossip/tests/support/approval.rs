//! A test person compares the displayed codes and approves a pending join.
use std::sync::Arc;
use tokio::sync::Mutex;
use vor_vault::local::LocalVault;

pub async fn approve_join(owner: &Arc<Mutex<LocalVault>>, joiner: &Arc<Mutex<LocalVault>>) {
    let joiner = joiner.lock().await;
    let view = joiner.view();
    let pending = view.joining().expect("joining device");
    let invitation = pending.request().invitation().id();
    let code = pending.join_code().unwrap();
    let mut owner = owner.lock().await;
    let mut owner = owner.state().member().unwrap();
    let device = owner
        .access()
        .unwrap()
        .open_invitations()
        .unwrap()
        .into_iter()
        .find(|row| row.id == invitation)
        .and_then(|row| row.held)
        .expect("owner received request");
    assert_eq!(
        owner
            .access()
            .unwrap()
            .join_verification(device)
            .unwrap()
            .unwrap()
            .code,
        code
    );
    vor_test_fixtures::verify_join(&mut owner, device).unwrap();
}
