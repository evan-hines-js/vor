//! Private archives are local save jobs, never shared-vault replication.
use crate::{AppError, Application, Reply};
use serde::Deserialize;
use std::path::PathBuf;

/// What a private archive carries besides the private vault.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    PrivateOnly,
    /// The catch-up checkpoint a home without shared vaults retains.
    IncludeSharedAccess,
    /// The membership credentials and catch-up progress of one shared vault
    /// of the home, written `{"include_vault_access": n}`.
    #[cfg(feature = "networked")]
    IncludeVaultAccess(crate::SharedRef),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    #[serde(deserialize_with = "crate::decode_password")]
    pub password: vor_keys::Password,
    pub directory: PathBuf,
    pub name: String,
    pub scope: Scope,
}

impl Application {
    pub(crate) fn backup(&mut self, request: Backup) -> Result<Reply, AppError> {
        let runtime = self.runtime.clone();
        let provider = self.provider.fresh_storage();
        let name = vor_files::payload::FileName::new(request.name)
            .map_err(vor_files::store::StoreError::from)
            .map_err(vor_files::agent::AgentError::from)?;
        let open = self.local.home_mut()?;
        let plan = open.home.backup_plan(&request.password)?;
        let membership = match request.scope {
            Scope::PrivateOnly => None,
            Scope::IncludeSharedAccess => open.home.retained_shared_recovery()?,
            #[cfg(feature = "networked")]
            Scope::IncludeVaultAccess(shared) => {
                let session = open.shared.get(&shared).ok_or(AppError::NoSharedVault)?;
                Some(open.home.shared_recovery(&session.vault())?)
            }
        };
        let snapshot_parent = open.home.directory().to_owned();
        let files = open.private.file_layer_mut().files_mut()?;
        let job = files.save_backup(
            vor_files::backup::Save {
                plan,
                membership,
                provider,
                name,
                snapshot_parent,
            },
            request.directory,
            &runtime,
        )?;
        Ok(Reply::FileJob {
            job,
            status: files.status(job)?,
        })
    }
}

/// Source and destination are local adapter inputs, never archive contents.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreBackup {
    source: PathBuf,
    #[serde(deserialize_with = "crate::decode_password")]
    password: vor_keys::Password,
    #[serde(default)]
    place: crate::requests::PlaceRequest,
}

pub(crate) struct RestoreInput {
    source: std::fs::File,
    password: vor_keys::Password,
    place: vor_vault::location::Place,
}

pub(crate) struct PendingRestore {
    pub(crate) challenge: vor_keys::header::FactorChallenge,
    pub(crate) input: RestoreInput,
}

impl Application {
    pub(crate) fn restore_backup(&mut self, request: RestoreBackup) -> Result<(), AppError> {
        if self.local.is_open() {
            return Err(AppError::RestoreNeedsLock);
        }
        // A nonblocking regular-file open prevents a selected FIFO/device from
        // holding the command indefinitely. Keep the opened file, not its path.
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let mut source = options.open(request.source)?;
        if !source.metadata()?.is_file() {
            return Err(std::io::Error::other("Choose a regular backup file").into());
        }
        let opening = vor_vault::backup::header(&mut source)
            .map_err(vor_vault::location::LocationError::from)?
            .open(&request.password)
            .map_err(vor_vault::location::LocationError::from)?;
        let input = RestoreInput {
            source,
            password: request.password,
            place: request.place.into(),
        };
        match opening {
            vor_keys::header::Opening::Unlocked(unlocked) => self.finish_restore(input, unlocked),
            vor_keys::header::Opening::NeedsFactor(challenge) => {
                self.hold(crate::Slot::Unlocking(Box::new(
                    crate::security_keys::PendingOpen::Restore(PendingRestore { challenge, input }),
                )));
                Ok(())
            }
        }
    }

    pub(crate) fn finish_restore(
        &mut self,
        input: RestoreInput,
        unlocked: vor_keys::header::Unlocked,
    ) -> Result<(), AppError> {
        use vor_vault::{
            backup::{Part, Restore},
            location::LocationError,
        };
        let protection = crate::security_keys::Protecting::from(&unlocked.protection);
        let restore = Restore::open(input.source, unlocked).map_err(LocationError::from)?;
        let provider = self.provider.fresh_storage();
        let disk = self.disk.clone();
        let home = self.vaults().restore(
            &input.place,
            &input.password,
            restore,
            &provider,
            |home, private, archive| {
                vor_files::backup::restore_objects(
                    &private.extension_home()?,
                    disk,
                    &vor_files::cancel::Cancel::default(),
                )
                .map_err(|error| LocationError::Io(std::io::Error::other(error)))?;
                if archive.parts().any(|part| part == Part::Membership) {
                    let mut bytes = Vec::new();
                    archive.copy(Part::Membership, &mut bytes)?;
                    let recovery = vor_vault::recovery::MemberRecovery::from_bytes(bytes)?;
                    #[cfg(feature = "networked")]
                    home.restore_shared(&recovery, provider.fresh_storage(), |_| Ok(()))?;
                    #[cfg(not(feature = "networked"))]
                    home.retain_shared_recovery(&recovery)?;
                }
                Ok(())
            },
        )?;
        self.install(home, protection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking_pool::{BlockingPool, Job};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;

    /// Holds its next job once a thread has it: tells the sender so, then
    /// waits for the receiver. Locking drops a job no thread has yet.
    #[derive(Default)]
    struct HeldPool(Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>);

    impl BlockingPool for HeldPool {
        fn spawn(&self, runtime: &tokio::runtime::Handle, job: Job) -> tokio::task::JoinHandle<()> {
            let hold = self.0.lock().unwrap().take();
            runtime.spawn_blocking(move || {
                if let Some((held, release)) = hold {
                    held.send(()).unwrap();
                    release
                        .recv_timeout(Duration::from_secs(5))
                        .expect("release queued job");
                }
                job();
            })
        }
    }

    fn command(app: &mut Application, value: serde_json::Value) -> serde_json::Value {
        serde_json::to_value(app.run(serde_json::from_value(value).unwrap()).unwrap()).unwrap()
    }

    #[test]
    fn locking_drains_a_canceled_queued_backup_before_returning() {
        let directory = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        let pool = Arc::new(HeldPool::default());
        let mut app = Application::new(
            directory.path().to_owned(),
            vor_test_fixtures::provider(9330, "backup-lock", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.pool = pool.clone();
        command(
            &mut app,
            serde_json::json!({"kind":"create", "password":"pw"}),
        );
        let (release, wait) = mpsc::channel();
        let (held, holding) = mpsc::channel();
        *pool.0.lock().unwrap() = Some((held, wait));
        let job = command(
            &mut app,
            serde_json::json!({
                "kind":"backup", "password":"pw", "directory":output.path(),
                "name":"private.vor", "scope":"private_only"
            }),
        )["job"]
            .clone();
        command(
            &mut app,
            serde_json::json!({"kind":"cancel_file_job", "vault":"private", "job":job}),
        );
        holding
            .recv_timeout(Duration::from_secs(5))
            .expect("a thread has the backup");
        let (finished, result) = mpsc::channel();
        let locking = std::thread::spawn(move || {
            let reply = command(&mut app, serde_json::json!({"kind":"lock"}));
            finished.send(reply).unwrap();
            app
        });
        assert!(
            matches!(
                result.recv_timeout(Duration::from_millis(20)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "lock must drain the queued capability"
        );
        release.send(()).unwrap();
        assert_eq!(
            result.recv_timeout(Duration::from_secs(3)).unwrap()["status"],
            "locked"
        );
        let mut app = locking.join().unwrap();
        assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
        command(
            &mut app,
            serde_json::json!({"kind":"open", "password":"pw"}),
        );
        assert_eq!(
            std::fs::read_dir(output.path()).unwrap().count(),
            0,
            "reopening cannot resume an old export"
        );
    }

    struct HoldFlush {
        armed: std::sync::atomic::AtomicBool,
        reached: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl vor_files::test_utils::Faults for HoldFlush {
        fn before(&self, operation: vor_files::test_utils::Operation<'_>) -> std::io::Result<()> {
            if operation == vor_files::test_utils::Operation::SyncFile
                && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                self.reached.send(()).unwrap();
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .expect("release flush");
            }
            Ok(())
        }
    }

    #[test]
    fn canceling_a_backup_during_flush_never_publishes_it() {
        let directory = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        let (reached, waiting) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let disk = Arc::new(vor_files::test_utils::FaultDisk::new(HoldFlush {
            armed: std::sync::atomic::AtomicBool::new(false),
            reached,
            release: Mutex::new(resume),
        }));
        let mut app = Application::new(
            directory.path().to_owned(),
            vor_test_fixtures::provider(9334, "backup-flush", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.disk = disk.clone();
        command(
            &mut app,
            serde_json::json!({"kind":"create", "password":"pw"}),
        );
        disk.armed.store(true, std::sync::atomic::Ordering::SeqCst);
        let job = command(&mut app, serde_json::json!({"kind":"backup", "password":"pw", "scope":"private_only", "directory":output.path(), "name":"backup.vor"}))["job"].clone();
        waiting
            .recv_timeout(Duration::from_secs(3))
            .expect("backup reached its flush");
        assert!(!output.path().join("backup.vor").exists());
        command(
            &mut app,
            serde_json::json!({"kind":"cancel_file_job", "vault":"private", "job":job}),
        );
        release.send(()).unwrap();
        // Lock drains the active worker before the cleanup assertion.
        command(&mut app, serde_json::json!({"kind":"lock"}));
        assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
    }

    #[derive(Default)]
    struct ImmediatePool {
        vault: Mutex<Option<Arc<tokio::sync::Mutex<vor_vault::local::LocalVault>>>>,
    }
    impl BlockingPool for ImmediatePool {
        fn spawn(&self, runtime: &tokio::runtime::Handle, job: Job) -> tokio::task::JoinHandle<()> {
            if let Some(vault) = self.vault.lock().unwrap().as_ref() {
                assert!(
                    vault.try_lock().is_ok(),
                    "backup admission holds the vault needed by its worker"
                );
            }
            crate::blocking_pool::Immediate.spawn(runtime, job)
        }
    }

    #[test]
    fn backup_can_run_to_completion_on_the_serial_simulator_pool() {
        let directory = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        let pool = Arc::new(ImmediatePool::default());
        let mut app = Application::new(
            directory.path().to_owned(),
            vor_test_fixtures::provider(9335, "backup-serial", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.pool = pool.clone();
        command(
            &mut app,
            serde_json::json!({"kind":"create", "password":"pw"}),
        );
        *pool.vault.lock().unwrap() = Some(
            app.local
                .private()
                .unwrap()
                .file_layer()
                .files()
                .unwrap()
                .vault(),
        );
        let reply = command(
            &mut app,
            serde_json::json!({"kind":"backup", "password":"pw", "scope":"private_only", "directory":output.path(), "name":"backup.vor"}),
        );
        assert_eq!(reply["status"]["kind"], "saved");
        pool.vault.lock().unwrap().take();
    }

    #[test]
    fn retained_credentials_are_exported_only_with_explicit_shared_access_scope() {
        use vor_vault::backup::{Part, Verified};
        let directory = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        let mut app = Application::new(
            directory.path().to_owned(),
            vor_test_fixtures::provider(9336, "retained-export", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.pool = Arc::new(ImmediatePool::default());
        command(
            &mut app,
            serde_json::json!({"kind":"create", "password":"pw"}),
        );
        let (key, _) = app
            .vaults()
            .find_private_key_for_test(&vor_test_fixtures::password("pw"))
            .unwrap()
            .unwrap();
        let members = vor_test_fixtures::vault_group(
            &directory.path().join("members"),
            vor_test_fixtures::group(76),
            2,
            9336,
            &vor_test_fixtures::clock(),
        );
        let checkpoint = members[1].recovery_checkpoint(&key).unwrap();
        app.local
            .home_mut()
            .unwrap()
            .home
            .retain_shared_recovery(&checkpoint)
            .unwrap();
        let vault = app
            .local
            .private()
            .unwrap()
            .file_layer()
            .files()
            .unwrap()
            .vault()
            .blocking_lock()
            .group_id();
        for (scope, expected) in [("private_only", false), ("include_shared_access", true)] {
            let reply = command(
                &mut app,
                serde_json::json!({
                    "kind":"backup", "password":"pw", "scope":scope,
                    "directory":output.path(), "name":scope,
                }),
            );
            assert_eq!(reply["status"]["kind"], "saved");
            let mut archive = Verified::open(
                std::fs::File::open(output.path().join(scope)).unwrap(),
                &key,
                vault,
            )
            .unwrap();
            assert_eq!(
                archive.parts().any(|part| part == Part::Membership),
                expected
            );
            if expected {
                let mut bytes = Vec::new();
                archive.copy(Part::Membership, &mut bytes).unwrap();
                assert_eq!(bytes, checkpoint.as_bytes());
            }
        }
        #[cfg(feature = "networked")]
        assert!(app.local.sessions().next().is_none());
    }
}
