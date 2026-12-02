//! Vor's own commands each need a permission, so the page can call only
//! the ones its capability grants.
fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "execute",
            "approve",
            "enter_secret",
            "show_secret",
            "show_entered",
            "close_secrets",
            "copy",
            "copy_shown",
            "activity",
            "watch_locks",
            "lock_cleared",
            "choose_file",
            "choose_folder",
        ]),
    ))
    .expect("the Tauri build configuration is valid");
}
