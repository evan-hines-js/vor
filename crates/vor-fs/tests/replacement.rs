use std::io;
use vor_fs::{create_storage_dir_all, no_checkpoint};

#[test]
fn rejected_staging_names_cannot_delete_files() {
    let root = tempfile::tempdir().unwrap();
    let storage = create_storage_dir_all(&root.path().join("vault")).unwrap();
    let victim = root.path().join("keep");
    std::fs::write(&victim, b"original").unwrap();

    for name in ["../keep".to_owned(), victim.to_str().unwrap().to_owned()] {
        let error = storage
            .stage(&name, b"replacement", &mut no_checkpoint)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
    }
}
