//! Process setup shared by every Vor executable: crash-dump hardening, the
//! redacting log format, and the home directory the default vault lives under.
use std::path::PathBuf;

/// Log warnings, and Vor's own network events, to standard error. Dependency
/// events show only their call site: their fields and spans can hold routing
/// identifiers. `RUST_LOG` raises the level for debugging, never replacing
/// the redacting format; an invalid filter is an error. `VOR_DEBUG_TOR=1`
/// alone shows dependency fields and spans, with Arti's own scrubbing of
/// addresses and relays off, after a plain warning that the log identifies
/// this device on the network.
///
/// # Errors
/// Returns an error for invalid environment settings, an existing global
/// subscriber, or failure to disable Tor scrubbing when explicitly requested.
pub fn init() -> Result<(), &'static str> {
    let filter = filter(std::env::var_os("RUST_LOG"))?;
    let detail = detail(std::env::var_os("VOR_DEBUG_TOR"))?;
    let builder = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    let started = match detail {
        Detail::Redacted => builder.event_format(DiagnosticFormat).try_init(),
        Detail::Unredacted => builder.try_init(),
    };
    started.map_err(|_| "Diagnostics were already started")?;
    if detail == Detail::Unredacted {
        // Arti scrubs addresses and relay identities in its own messages;
        // the switch shows them too, for the life of the process.
        let shown = safelog::disable_safe_logging()
            .map_err(|_| "Tor's log scrubbing could not be turned off")?;
        std::mem::forget(shown);
        warn_unredacted();
    }
    Ok(())
}

/// How much of a dependency event the log shows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Detail {
    /// The call site only.
    Redacted,
    /// Every field and span, for debugging Tor on one's own machine.
    Unredacted,
}

const UNREDACTED_WARNING: &str = "VOR_DEBUG_TOR is on: this log contains network details that can identify this device. Do not share it.";

/// The switch is on only at exactly `1`; any other value is an error, so a
/// mistyped switch never leaves a person believing details are hidden or
/// shown when they are not.
fn detail(value: Option<std::ffi::OsString>) -> Result<Detail, &'static str> {
    match value {
        None => Ok(Detail::Redacted),
        Some(value) if value == "1" => Ok(Detail::Unredacted),
        Some(_) => Err("VOR_DEBUG_TOR must be 1 or unset"),
    }
}

fn warn_unredacted() {
    tracing::warn!(target: "vor_network", "{UNREDACTED_WARNING}");
}

/// What [`harden`] put in place, which the `computer_check` reply names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hardened {
    pub swap: vor_fs::SwapProtection,
    pub confinement: vor_fs::sandbox::Confined,
}

/// On Linux, have the C library's heap overwrite what it frees, starting
/// this program again in its own place when that needs setting
/// ([`vor_fs::memory::wipe_c_heap_on_free`]); then keep this process's
/// memory out of crash dumps
/// ([`vor_fs::keep_memory_out_of_crash_dumps`]) and out of swap as far as
/// this computer allows ([`vor_fs::keep_memory_out_of_swap`]), then put
/// the process behind its walls ([`vor_fs::sandbox::confine`]) around
/// `folder`, the one folder Vor writes its homes in, and `home`, the
/// person's home folder. Every executable that
/// holds vault secrets calls this first, before anything secret is in
/// memory and before any other thread starts: the swap step talks to the
/// session's service manager, which the walls then close off.
///
/// # Errors
/// Returns an error if heap-hardening restart, crash-dump prevention, private
/// folder creation, or process confinement fails. Swap protection is reported
/// separately in the returned status.
pub fn harden(folder: &std::path::Path, home: &std::path::Path) -> Result<Hardened, String> {
    #[cfg(target_os = "linux")]
    vor_fs::memory::wipe_c_heap_on_free()
        .map_err(|_| "Could not restart to wipe freed memory".to_owned())?;
    vor_fs::keep_memory_out_of_crash_dumps().map_err(|_| "Could not turn off core dumps")?;
    let swap = vor_fs::keep_memory_out_of_swap();
    vor_fs::create_private_dir_all(folder)
        .map_err(|error| format!("Could not make Vor's folder: {error}"))?;
    let session = vor_fs::sandbox::SessionFolders {
        config: std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        runtime: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
    };
    let confinement = vor_fs::sandbox::confine(&vor_fs::sandbox::Confinement::new(
        folder.to_path_buf(),
        home,
        session,
    ))
    .map_err(|error| error.to_string())?;
    Ok(Hardened { swap, confinement })
}

/// Vor's own folder inside the person's home folder.
#[must_use]
pub fn vault_folder(mut home: PathBuf) -> PathBuf {
    home.push(".vor");
    home
}

/// The current user's home directory.
///
/// # Errors
/// Returns an error if the platform's home-directory environment variable is unset.
pub fn home() -> Result<PathBuf, &'static str> {
    #[cfg(windows)]
    let variable = "USERPROFILE";
    #[cfg(not(windows))]
    let variable = "HOME";
    std::env::var_os(variable)
        .map(PathBuf::from)
        .ok_or("Home directory unavailable")
}

fn filter(
    value: Option<std::ffi::OsString>,
) -> Result<tracing_subscriber::EnvFilter, &'static str> {
    let filter = match value {
        Some(value) => value
            .into_string()
            .map_err(|_| "Invalid diagnostics filter")?,
        None => "warn,vor_network=info".to_owned(),
    };
    tracing_subscriber::EnvFilter::try_new(filter).map_err(|_| "Invalid diagnostics filter")
}

// Dependency diagnostics must never format event fields or span context.
struct DiagnosticFormat;
impl<S, N> tracing_subscriber::fmt::FormatEvent<S, N> for DiagnosticFormat
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> tracing_subscriber::fmt::FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &tracing_subscriber::fmt::FmtContext<'_, S, N>,
        mut writer: tracing_subscriber::fmt::format::Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        use tracing_subscriber::fmt::time::FormatTime;
        let metadata = event.metadata();
        tracing_subscriber::fmt::time::SystemTime.format_time(&mut writer)?;
        write!(
            writer,
            " {} {}:{}",
            metadata.level(),
            metadata.target(),
            metadata.line().unwrap_or(0)
        )?;
        if metadata.target() == "vor_network" {
            write!(writer, " ")?;
            ctx.field_format().format_fields(writer.by_ref(), event)?;
        }
        writeln!(writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn dependency_diagnostics_never_format_fields_or_span_context() {
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .event_format(DiagnosticFormat)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("private_span_marker", route = "private_route_marker");
            let _entered = span.enter();
            tracing::warn!(target: "arti_client", secret="private_field_marker", "private_message_marker");
            tracing::warn!(target: "vor_network", reason="safe_category", "safe_application_event");
        });
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(output.contains("arti_client"));
        assert!(output.contains("safe_application_event"));
        assert!(output.contains("safe_category"));
        assert!(
            !output.contains("private_"),
            "dependency event fields or span context leaked"
        );
    }
    #[test]
    fn opt_in_debug_diagnostics_keep_dependency_fields_redacted() {
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(filter(Some("off,tor_hsservice=debug".into())).unwrap())
            .event_format(DiagnosticFormat)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::debug_span!(target: "tor_hsservice", "private_span_marker", route="private_route_marker");
            let _entered = span.enter();
            tracing::debug!(target: "tor_hsservice", address="private_address_marker", "private_startup_message_marker");
        });
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(output.contains("tor_hsservice"));
        assert!(!output.contains("private_"));
    }

    #[test]
    fn tor_details_are_shown_only_when_the_switch_is_exactly_on() {
        assert_eq!(detail(None), Ok(Detail::Redacted));
        assert_eq!(detail(Some("1".into())), Ok(Detail::Unredacted));
        assert!(detail(Some("0".into())).is_err());
        assert!(detail(Some("yes".into())).is_err());
    }
    #[test]
    fn unredacted_diagnostics_show_dependency_fields_after_a_plain_warning() {
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            warn_unredacted();
            tracing::warn!(target: "tor_hsservice", hsdir="hsdir_marker", "upload_marker");
        });
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let warning = output.find(UNREDACTED_WARNING).expect("warning first");
        let event = output.find("upload_marker").expect("dependency message");
        assert!(warning < event);
        assert!(output.contains("hsdir_marker"));
    }

    #[test]
    fn invalid_diagnostic_filter_is_rejected() {
        assert!(filter(Some("tor_hsservice=not_a_level".into())).is_err());
    }
}
