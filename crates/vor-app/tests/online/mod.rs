//! Bringing a test host online.

/// Take the host's open vault online, and wait until its network is ready.
pub fn online(runtime: &tokio::runtime::Runtime, host: &vor_app::native_host::NativeHost) {
    host.execute(vor_app::Request::Change(Box::new(
        vor_app::ChangeRequest::Network(vor_app::NetworkChange::GoOnline {
            shared: vor_app::SharedRef::FIRST,
        }),
    )))
    .unwrap();
    for _ in 0..1000 {
        runtime.block_on(async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        });
        let reply = serde_json::to_value(
            host.execute(vor_app::Request::Read(vor_app::ReadRequest::List {
                since: vor_app::Since::new(),
            }))
            .unwrap(),
        )
        .unwrap();
        if reply["shared"][0]["connectivity"]["kind"] == "ready" {
            return;
        }
    }
    panic!("host did not launch");
}
