//! The private-only build: shared sessions and network commands do not
//! exist in it, and its directory names no shared vault; private commands
//! use the common implementation.

#[cfg(test)]
mod tests {
    use crate::blocking_pool::Immediate;
    use crate::Application;
    use serde_json::json;
    use std::sync::Arc;

    fn app(path: &std::path::Path) -> Application {
        let mut app = Application::new(
            path.to_owned(),
            vor_test_fixtures::provider(9340, "offline-app", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.pool = Arc::new(Immediate);
        app
    }

    fn run(app: &mut Application, command: &serde_json::Value) -> serde_json::Value {
        serde_json::to_value(
            app.run(crate::refusal::decode_value(command).unwrap())
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn shared_targets_and_network_commands_do_not_decode() {
        for command in [
            json!({"kind":"go_online","shared":0}),
            json!({"kind":"go_offline","shared":0}),
            json!({"kind":"sync","shared":0}),
            json!({"kind":"cancel_sync","shared":0}),
            json!({"kind":"create_shared"}),
            json!({"kind":"members","shared":0}),
            json!({"kind":"bridges","shared":0}),
            json!({"kind":"share","shared":0,"access":"read_write"}),
            json!({"kind":"set_toggle","shared":0,"setting":"auto_sync","on":true}),
            json!({"kind":"set_onion_retention","shared":0,"retention":{"kind":"indefinite"}}),
            json!({"kind":"set_value","vault":{"shared":0},"key":"entry","value":vor_test_fixtures::entry::secret_text(&[]),"expected":[]}),
            json!({"kind":"summaries","vault":{"shared":0}}),
        ] {
            assert!(crate::refusal::decode_value(&command).is_err(), "{command}");
        }
        assert!(serde_json::from_value::<crate::VaultName>(json!({"shared":0})).is_err());
        assert!(crate::refusal::decode_value(&json!({"kind":"search","query":"entry"})).is_ok());
        assert!(
            crate::refusal::decode_value(&json!({"kind":"summaries","vault":"private"})).is_ok()
        );
    }

    #[test]
    fn reopening_a_networked_home_never_opens_its_shared_database() {
        let root = tempfile::tempdir().unwrap();
        let mut app = app(root.path());
        run(&mut app, &json!({"kind":"create","password":"pw"}));
        run(
            &mut app,
            &json!({"kind":"set_value","vault":"private","key":"mine","value":vor_test_fixtures::entry::secret_text(&[("note", "kept")]),"expected":[]}),
        );
        let provider = app.provider.fresh_storage();
        let home = &mut app.local.home_mut().unwrap().home;
        let (_, shared) = home.create_shared(provider, |_| Ok(())).unwrap();
        let path = shared.path().to_owned();
        drop(shared);
        run(&mut app, &json!({"kind":"lock"}));
        // If private-only opening touches this database, it must fail.
        let marker = b"shared database unavailable; private opening must not read it";
        std::fs::write(&path, marker).unwrap();
        let reply = run(&mut app, &json!({"kind":"open","password":"pw"}));
        assert_eq!(reply["status"], "open");
        assert_eq!(reply["private"]["entries"][0]["key"], "mine");
        assert!(reply.get("shared").is_none());
        assert_eq!(reply["retained_shared_access"], false);
        run(&mut app, &json!({"kind":"lock"}));
        assert_eq!(std::fs::read(path).unwrap(), marker);
    }

    /// A private-only backup leaves out the retained shared access, and one
    /// that includes it carries exactly `checkpoint`.
    fn backups_carry_shared_access_only_when_asked(
        restored: &mut Application,
        output: &std::path::Path,
        key: &vor_keys::MasterKey,
        group: vor_ids::GroupId,
        checkpoint: &vor_vault::recovery::MemberRecovery,
    ) {
        use vor_vault::backup::{Part, Verified};
        for (scope, include) in [("private_only", false), ("include_shared_access", true)] {
            let saved = run(
                restored,
                &json!({"kind":"backup","password":"pw","scope":scope,"directory":output,"name":scope}),
            );
            assert_eq!(saved["status"]["kind"], "saved");
            let mut archive =
                Verified::open(std::fs::File::open(output.join(scope)).unwrap(), key, group)
                    .unwrap();
            assert_eq!(
                archive.parts().any(|part| part == Part::Membership),
                include
            );
            if include {
                let mut bytes = Vec::new();
                archive.copy(Part::Membership, &mut bytes).unwrap();
                assert_eq!(bytes, checkpoint.as_bytes());
            }
        }
    }
    #[test]
    fn relocated_backup_restores_private_data_and_only_retains_shared_credentials() {
        let root = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        let mut original = app(&root.path().join("original"));
        run(&mut original, &json!({"kind":"create","password":"pw"}));
        run(
            &mut original,
            &json!({"kind":"set_value","vault":"private","key":"mine","value":vor_test_fixtures::entry::secret_text(&[("note", "kept")]),"expected":[]}),
        );
        let attachment = root.path().join("attachment.bin");
        let payload = vec![0x5a; 150_000];
        std::fs::write(&attachment, &payload).unwrap();
        let saved = run(
            &mut original,
            &json!({"kind":"set_value", "vault":"private", "key":"payload",
            "value":vor_test_fixtures::entry::secret_text(&[]), "attach":[{"field":"file", "source":attachment}], "expected":[]}),
        );
        assert_eq!(saved["status"]["kind"], "shared");
        std::fs::remove_file(attachment).unwrap();
        let (key, _) = original
            .vaults()
            .find_private_key_for_test(&vor_test_fixtures::password("pw"))
            .unwrap()
            .unwrap();
        let members = vor_test_fixtures::vault_group(
            &root.path().join("members"),
            vor_test_fixtures::group(77),
            2,
            9341,
            &vor_test_fixtures::clock(),
        );
        let checkpoint = members[1].recovery_checkpoint(&key).unwrap();
        original
            .local
            .home_mut()
            .unwrap()
            .home
            .retain_shared_recovery(&checkpoint)
            .unwrap();
        let saved = run(
            &mut original,
            &json!({"kind":"backup","password":"pw","scope":"include_shared_access","directory":output.path(),"name":"original.vor"}),
        );
        assert_eq!(saved["status"]["kind"], "saved");
        let moved = output.path().join("renamed.vor");
        std::fs::rename(output.path().join("original.vor"), &moved).unwrap();
        run(&mut original, &json!({"kind":"lock"}));
        let mut restored = app(&root.path().join("restored"));
        let reply = run(
            &mut restored,
            &json!({"kind":"restore_backup","source":moved,"password":"pw"}),
        );
        assert_eq!(reply["status"], "open");
        assert_eq!(reply["private"]["entries"][0]["key"], "mine");
        let version = &reply["private"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == "payload")
            .unwrap()["versions"][0];
        let saved = run(
            &mut restored,
            &json!({"kind":"save_copy", "vault":"private",
            "revision":version["revision"], "file":version["files"][0]["id"],
            "directory":output.path()}),
        );
        assert_eq!(saved["status"]["kind"], "saved");
        assert_eq!(
            std::fs::read(saved["status"]["path"].as_str().unwrap()).unwrap(),
            payload
        );
        let home = &restored.local.home().unwrap().home;
        assert!(!home.has_shared());
        assert!(!home
            .directory()
            .join(vor_vault::layout::shared_database(
                vor_vault::home::SharedSlot::FIRST
            ))
            .exists());
        assert_eq!(
            home.retained_shared_recovery().unwrap().unwrap().as_bytes(),
            checkpoint.as_bytes()
        );
        let group = restored.local.private().unwrap().vault().group_id();
        backups_carry_shared_access_only_when_asked(
            &mut restored,
            output.path(),
            &key,
            group,
            &checkpoint,
        );
    }
}
