//! Where Vor and every framework it starts may write on this computer: the
//! one place that decides it. The installed build keeps homes in the
//! person's home folder and on mounted drives. The portable build
//! (`--features portable`) runs only from a mounted drive, keeps homes on
//! that drive alone, and points every framework folder (web view data,
//! caches, preferences, temporary files) into a scratch folder that is
//! emptied at every start and exit: in RAM under `$XDG_RUNTIME_DIR` on
//! Linux, on the stick itself on macOS and Windows. In an installed build
//! the portable footprint does not exist, and in a portable build the
//! installed one does not.
#[cfg(any(feature = "portable", test))]
pub use rules::*;

/// Where this run of Vor writes.
pub enum Footprint {
    /// The person's home folder, and every mounted drive.
    #[cfg(not(feature = "portable"))]
    Installed { home: std::path::PathBuf },
    /// The drive Vor runs from, and its scratch folder.
    #[cfg(feature = "portable")]
    Portable { stick: StickRoot, scratch: Scratch },
}

impl Footprint {
    /// The folder every window's web view keeps its data in, when this
    /// footprint names one: the portable build's scratch on Windows, whose
    /// web view takes it as an option. Elsewhere the web view's own
    /// default, which the environment already points into scratch.
    #[must_use]
    pub fn webview_data(&self) -> Option<std::path::PathBuf> {
        match self {
            #[cfg(not(feature = "portable"))]
            Self::Installed { .. } => None,
            #[cfg(feature = "portable")]
            Self::Portable { scratch, .. } => cfg!(windows).then(|| scratch.webview()),
        }
    }

    /// The one folder this run writes its homes in, which the process's
    /// walls keep writable: Vor's folder in the person's home, or the
    /// stick the portable build runs from.
    #[must_use]
    pub fn writable(&self) -> std::path::PathBuf {
        match self {
            #[cfg(not(feature = "portable"))]
            Self::Installed { home } => vor_app::diagnostics::vault_folder(home.clone()),
            #[cfg(feature = "portable")]
            Self::Portable { stick, .. } => stick.drive().root().to_path_buf(),
        }
    }

    /// Vor is exiting: the portable build empties its scratch. What a
    /// closing web view process still holds goes at the next start.
    pub fn leave(&self) {
        match self {
            #[cfg(not(feature = "portable"))]
            Self::Installed { .. } => {}
            #[cfg(feature = "portable")]
            Self::Portable { scratch, .. } => {
                if scratch.empty().is_err() {
                    eprintln!(
                        "Vor's scratch folder is still in use; Vor empties it at the next start."
                    );
                }
            }
        }
    }
}

/// Where this run writes, decided first in `main`.
#[cfg(not(feature = "portable"))]
pub fn detect() -> Result<Footprint, Box<dyn std::error::Error>> {
    Ok(Footprint::Installed {
        home: vor_app::diagnostics::home()?,
    })
}

/// Where this run writes, decided first in `main`: the drive the portable
/// build runs from, after it runs itself again in place when its
/// environment is not yet set. Earlier runs' scratch on the stick is
/// emptied, and this run's made empty.
#[cfg(feature = "portable")]
pub fn detect() -> Result<Footprint, Box<dyn std::error::Error>> {
    use vor_fs::Drives;
    let executable = std::env::current_exe()?;
    let random = vor_crypto::Provider::default().random_array()?;
    let variable = |name: &str| std::env::var_os(name);
    let launch = Launch {
        executable: &executable,
        variable: &variable,
        random,
    };
    let drives = vor_fs::SystemDrives.mounted()?;
    match portable(Platform::THIS, &launch, &drives)? {
        Start::Run { stick, scratch } => {
            // A web view process of an earlier run that is still closing
            // keeps its folder until the next start.
            if Platform::THIS != Platform::Linux {
                if let Some(run) = scratch.path().parent() {
                    if Scratch(run.to_owned()).empty().is_err() {
                        eprintln!("An earlier run's scratch folder is still in use; Vor empties it next time.");
                    }
                }
            }
            scratch.empty()?;
            Ok(Footprint::Portable {
                stick: StickRoot(stick),
                scratch,
            })
        }
        Start::Again { environment } => Err(again(&executable, &environment).into()),
    }
}

/// Run this executable again in place with `environment` set: the same
/// process, with no child and no helper. It returns only on failure.
#[cfg(all(feature = "portable", unix))]
fn again(
    executable: &std::path::Path,
    environment: &[(&'static str, std::ffi::OsString)],
) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    let mut command = std::process::Command::new(executable);
    command.args(std::env::args_os().skip(1));
    for (name, value) in environment {
        command.env(name, value);
    }
    command.exec()
}

/// Windows takes its web view folder as an option, so it never runs again.
#[cfg(all(feature = "portable", windows))]
fn again(_: &std::path::Path, _: &[(&'static str, std::ffi::OsString)]) -> std::io::Error {
    std::io::Error::other("the portable Vor needs no second start on Windows")
}

#[cfg(any(feature = "portable", test))]
mod rules {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    /// The variable carrying the scratch folder into the process that runs
    /// after the in-place re-execution, which checks it.
    pub const SCRATCH_VARIABLE: &str = "VOR_SCRATCH";

    /// The mounted drive the portable executable runs from.
    #[cfg(feature = "portable")]
    pub struct StickRoot(pub(super) vor_fs::Drive);

    #[cfg(feature = "portable")]
    impl StickRoot {
        #[must_use]
        pub fn drive(&self) -> &vor_fs::Drive {
            &self.0
        }
    }

    /// The folder frameworks may write in while Vor runs, never inside a
    /// home.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Scratch(pub(super) PathBuf);

    impl Scratch {
        #[must_use]
        pub fn path(&self) -> &Path {
            &self.0
        }

        /// The web view's data folder, which only Windows takes as an
        /// option.
        #[must_use]
        pub fn webview(&self) -> PathBuf {
            self.0.join("webview")
        }

        /// Empty the folder, making it if it is missing: the one way
        /// scratch is cleared, at start and at exit.
        pub fn empty(&self) -> std::io::Result<()> {
            match std::fs::remove_dir_all(&self.0) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            std::fs::create_dir_all(&self.0)
        }
    }

    /// The platform whose rules apply, so every platform's rules are
    /// tested on any computer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Platform {
        Linux,
        MacOs,
        Windows,
    }

    #[cfg(feature = "portable")]
    impl Platform {
        #[cfg(target_os = "linux")]
        pub const THIS: Self = Self::Linux;
        #[cfg(target_os = "macos")]
        pub const THIS: Self = Self::MacOs;
        #[cfg(windows)]
        pub const THIS: Self = Self::Windows;
    }

    /// Why the portable build will not start here, in plain words.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Refusal {
        NotOnADrive,
        Translocated,
        NoRuntimeFolder,
    }

    impl std::fmt::Display for Refusal {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(match self {
                Self::NotOnADrive => "This is the portable Vor. It runs only from a USB stick or another drive, so it leaves nothing on the computer. Put it back on the stick and start it from there.",
                Self::Translocated => "macOS moved this copy of Vor to a hidden folder before starting it, so it can't tell which stick it's on. Start Vor from Terminal as the README shows.",
                Self::NoRuntimeFolder => "This computer gives Vor no private folder in memory ($XDG_RUNTIME_DIR), so the portable Vor would have to write on the computer. It won't start.",
            })
        }
    }

    impl std::error::Error for Refusal {}

    /// What the process runs with: its executable, its environment, and
    /// fresh randomness for a scratch folder's name.
    pub struct Launch<'a> {
        pub executable: &'a Path,
        pub variable: &'a dyn Fn(&str) -> Option<OsString>,
        pub random: [u8; 8],
    }

    /// How the portable build starts: at once, or by first running itself
    /// again in place with `environment` set, so every framework reads it
    /// from its first instruction.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Start {
        Run {
            stick: vor_fs::Drive,
            scratch: Scratch,
        },
        Again {
            environment: Vec<(&'static str, OsString)>,
        },
    }

    /// The portable build's start on `platform`, from `launch` and the
    /// drives mounted now; a refusal when it runs from anywhere but a
    /// drive. A scratch variable that names a folder outside the one
    /// scratch belongs in, or an environment that differs from the one
    /// scratch needs, runs it again with a fresh one.
    pub fn portable(
        platform: Platform,
        launch: &Launch<'_>,
        drives: &[vor_fs::Drive],
    ) -> Result<Start, Refusal> {
        if platform == Platform::MacOs
            && launch
                .executable
                .components()
                .any(|part| part.as_os_str() == "AppTranslocation")
        {
            return Err(Refusal::Translocated);
        }
        let stick = vor_fs::drive_holding(drives, launch.executable)
            .ok_or(Refusal::NotOnADrive)?
            .clone();
        let base = match platform {
            Platform::Linux => PathBuf::from(
                (launch.variable)("XDG_RUNTIME_DIR")
                    .filter(|folder| Path::new(folder).is_absolute())
                    .ok_or(Refusal::NoRuntimeFolder)?,
            ),
            Platform::MacOs | Platform::Windows => launch
                .executable
                .parent()
                .ok_or(Refusal::NotOnADrive)?
                .join("run"),
        };
        if platform == Platform::Windows {
            return Ok(Start::Run {
                stick,
                scratch: Scratch(base.join(hex(launch.random))),
            });
        }
        let named = (launch.variable)(SCRATCH_VARIABLE).map(PathBuf::from);
        if let Some(scratch) = named.filter(|path| path.parent() == Some(base.as_path())) {
            let scratch = Scratch(scratch);
            let set = environment(platform, &scratch)
                .iter()
                .all(|(name, value)| (launch.variable)(name).as_ref() == Some(value));
            if set {
                return Ok(Start::Run { stick, scratch });
            }
        }
        let scratch = Scratch(base.join(hex(launch.random)));
        Ok(Start::Again {
            environment: environment(platform, &scratch),
        })
    }

    /// Every variable that points a framework into `scratch` on
    /// `platform`, and the scratch folder itself.
    #[must_use]
    pub fn environment(platform: Platform, scratch: &Scratch) -> Vec<(&'static str, OsString)> {
        let at = |folder: &str| scratch.path().join(folder).into_os_string();
        let mut variables = match platform {
            Platform::Linux => vec![
                ("XDG_CONFIG_HOME", at("config")),
                ("XDG_CACHE_HOME", at("cache")),
                ("XDG_DATA_HOME", at("data")),
                ("XDG_STATE_HOME", at("state")),
                ("GSETTINGS_BACKEND", OsString::from("memory")),
                ("MESA_SHADER_CACHE_DISABLE", OsString::from("true")),
            ],
            Platform::MacOs => vec![("CFFIXED_USER_HOME", at("home")), ("TMPDIR", at("tmp"))],
            Platform::Windows => Vec::new(),
        };
        variables.push((SCRATCH_VARIABLE, scratch.path().as_os_str().to_owned()));
        variables
    }

    /// A scratch folder's neutral name: 16 random hex digits.
    fn hex(random: [u8; 8]) -> String {
        use std::fmt::Write;
        let mut name = String::new();
        for byte in random {
            let _ = write!(name, "{byte:02x}");
        }
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    fn stick() -> vor_fs::Drive {
        vor_fs::Drive::new("STICK".to_owned(), PathBuf::from("/Volumes/STICK"))
    }

    fn start(
        platform: Platform,
        executable: &str,
        environment: &BTreeMap<String, OsString>,
    ) -> Result<Start, Refusal> {
        let variable = |name: &str| environment.get(name).cloned();
        portable(
            platform,
            &Launch {
                executable: Path::new(executable),
                variable: &variable,
                random: [0xAB; 8],
            },
            &[stick()],
        )
    }

    fn runtime_path() -> &'static str {
        if cfg!(windows) {
            "C:/run/user/1000"
        } else {
            "/run/user/1000"
        }
    }

    fn runtime() -> BTreeMap<String, OsString> {
        [("XDG_RUNTIME_DIR".to_owned(), OsString::from(runtime_path()))].into()
    }

    #[test]
    fn a_portable_build_on_the_computers_own_disk_refuses_to_start() {
        for platform in [Platform::Linux, Platform::MacOs, Platform::Windows] {
            assert_eq!(
                start(platform, "/Users/someone/vor/vor-desktop", &runtime()),
                Err(Refusal::NotOnADrive)
            );
        }
    }

    #[test]
    fn a_translocated_app_refuses_to_start() {
        assert_eq!(
            start(
                Platform::MacOs,
                "/Volumes/STICK/private/var/folders/xy/T/AppTranslocation/ABCD/d/vor-desktop",
                &BTreeMap::new(),
            ),
            Err(Refusal::Translocated)
        );
    }

    #[test]
    fn linux_scratch_lives_in_memory_or_vor_does_not_start() {
        assert_eq!(
            start(
                Platform::Linux,
                "/Volumes/STICK/vor/vor-desktop",
                &BTreeMap::new()
            ),
            Err(Refusal::NoRuntimeFolder)
        );
    }

    #[test]
    fn every_framework_directory_points_into_scratch() {
        for (platform, base) in [
            (Platform::Linux, runtime_path()),
            (Platform::MacOs, "/Volumes/STICK/vor/run"),
        ] {
            let Ok(Start::Again { environment }) =
                start(platform, "/Volumes/STICK/vor/vor-desktop", &runtime())
            else {
                panic!("{platform:?} runs itself again first");
            };
            let scratch = Path::new(base).join("abababababababab");
            for (name, value) in &environment {
                let value = Path::new(value);
                assert!(
                    value.starts_with(&scratch) || !value.is_absolute(),
                    "{platform:?} {name} points outside scratch"
                );
            }
            let names: Vec<_> = environment.iter().map(|(name, _)| *name).collect();
            let expected: &[&str] = match platform {
                Platform::Linux => &[
                    "XDG_CONFIG_HOME",
                    "XDG_CACHE_HOME",
                    "XDG_DATA_HOME",
                    "XDG_STATE_HOME",
                    "GSETTINGS_BACKEND",
                    "MESA_SHADER_CACHE_DISABLE",
                    SCRATCH_VARIABLE,
                ],
                _ => &["CFFIXED_USER_HOME", "TMPDIR", SCRATCH_VARIABLE],
            };
            assert_eq!(names, expected);
            let mut second = runtime();
            for (name, value) in environment {
                second.insert(name.to_owned(), value);
            }
            assert_eq!(
                start(platform, "/Volumes/STICK/vor/vor-desktop", &second),
                Ok(Start::Run {
                    stick: stick(),
                    scratch: Scratch(scratch),
                })
            );
        }
        let Ok(Start::Run { scratch, .. }) = start(
            Platform::Windows,
            "/Volumes/STICK/vor/vor-desktop.exe",
            &runtime(),
        ) else {
            panic!("Windows starts at once");
        };
        assert!(scratch.webview().starts_with("/Volumes/STICK/vor/run"));
    }

    #[test]
    fn a_forged_scratch_variable_outside_runtime_dir_re_executes() {
        let mut forged = runtime();
        let outside = Scratch(PathBuf::from("/home/someone/.cache/vor"));
        for (name, value) in environment(Platform::Linux, &outside) {
            forged.insert(name.to_owned(), value);
        }
        assert!(matches!(
            start(Platform::Linux, "/Volumes/STICK/vor/vor-desktop", &forged),
            Ok(Start::Again { .. })
        ));
    }

    #[test]
    fn emptying_scratch_leaves_an_empty_folder() {
        let directory = tempfile::tempdir().unwrap();
        let scratch = Scratch(directory.path().join("run/abc"));
        scratch.empty().unwrap();
        std::fs::write(scratch.path().join("left"), b"x").unwrap();
        scratch.empty().unwrap();
        assert_eq!(std::fs::read_dir(scratch.path()).unwrap().count(), 0);
    }
}
