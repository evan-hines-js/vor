//! The native pickers return a path only. Storing a file and saving a copy
//! are app commands. The portable build opens no system picker: each one
//! keeps recent-item traces on the computer (Windows' dialog history,
//! macOS' last folder, GTK's recently used list), so it refuses instead.
use std::path::PathBuf;
#[cfg(not(feature = "portable"))]
use tauri_plugin_dialog::{DialogExt, FilePath};

/// What the portable build answers a picker.
#[cfg(feature = "portable")]
const PORTABLE: &str = "The portable Vor opens no system file picker, since the computer would remember what it showed. Choosing files from the portable Vor is not available yet.";

/// The path a picker opened by `pick` returns, if the person chose one.
#[cfg(not(feature = "portable"))]
async fn chosen(
    pick: impl FnOnce(Box<dyn FnOnce(Option<FilePath>) + Send>),
) -> Result<Option<PathBuf>, String> {
    let (send, receive) = tokio::sync::oneshot::channel();
    pick(Box::new(move |path| {
        let _ = send.send(path);
    }));
    receive
        .await
        .map_err(|_| "The picker closed unexpectedly".to_owned())?
        .map(|path| {
            path.into_path()
                .map_err(|_| "Choose a place on this computer".to_owned())
        })
        .transpose()
}

/// What a file is picked for, which the picker's title says: by default a file
/// to keep safe, `keepass_database` or `keepass_key_file` for an import,
/// `private_backup` for a restore, or `bundle` for a bundle from another
/// computer.
fn file_title(purpose: Option<&str>) -> Result<&'static str, String> {
    match purpose {
        None => Ok("Choose a file to keep safe"),
        Some("keepass_database") => Ok("Choose a KeePass database"),
        Some("keepass_key_file") => Ok("Choose the KeePass database's key file"),
        Some("private_backup") => Ok("Choose a private vault backup"),
        Some("bundle") => Ok("Choose a bundle from your other computer"),
        Some(_) => Err("Unknown file picker".to_owned()),
    }
}

#[cfg(not(feature = "portable"))]
#[tauri::command]
pub async fn choose_file(
    app: tauri::AppHandle,
    purpose: Option<String>,
) -> Result<Option<PathBuf>, String> {
    let title = file_title(purpose.as_deref())?;
    chosen(|done| {
        app.dialog().file().set_title(title).pick_file(done);
    })
    .await
}

#[cfg(feature = "portable")]
#[tauri::command]
pub async fn choose_file(
    _: tauri::AppHandle,
    purpose: Option<String>,
) -> Result<Option<PathBuf>, String> {
    file_title(purpose.as_deref())?;
    Err(PORTABLE.to_owned())
}

#[cfg(test)]
mod tests {
    use super::file_title;

    #[test]
    fn each_picker_says_what_it_is_for() {
        assert_eq!(file_title(None).unwrap(), "Choose a file to keep safe");
        assert_eq!(
            file_title(Some("keepass_database")).unwrap(),
            "Choose a KeePass database"
        );
        assert_eq!(
            file_title(Some("keepass_key_file")).unwrap(),
            "Choose the KeePass database's key file"
        );
        assert!(file_title(Some("anything else")).is_err());
        assert_eq!(
            file_title(Some("private_backup")).unwrap(),
            "Choose a private vault backup"
        );
        assert_eq!(
            file_title(Some("bundle")).unwrap(),
            "Choose a bundle from your other computer"
        );
    }
}

#[cfg(feature = "portable")]
#[tauri::command]
pub async fn choose_folder(_: tauri::AppHandle) -> Result<Option<PathBuf>, String> {
    Err(PORTABLE.to_owned())
}

#[cfg(not(feature = "portable"))]
#[tauri::command]
pub async fn choose_folder(app: tauri::AppHandle) -> Result<Option<PathBuf>, String> {
    chosen(|done| {
        app.dialog()
            .file()
            .set_title("Choose where to save a copy")
            .pick_folder(done);
    })
    .await
}
