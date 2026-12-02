//! One file name means the same plain file on every platform Vor runs on.
use vor_fs::FileName;

#[test]
fn names_every_platform_saves_as_plain_files_are_accepted() {
    for good in [
        "a",
        "report (1).pdf",
        "console.txt",
        "nullify.pdf",
        "COM10.txt",
        "LPT.txt",
        "COM\u{2074}",
        "aux_notes",
        ".config",
        "a. b",
        "a.b.c",
    ] {
        assert!(FileName::new(good).is_ok(), "{good}");
    }
}

/// Windows opens every one of these as a device or a stream, or cannot
/// hold it, so no platform creates it.
#[test]
fn device_stream_and_unholdable_names_are_refused() {
    let long = "x".repeat(256);
    for bad in [
        "",
        ".",
        "..",
        "...",
        "CON",
        "con",
        "Con.txt",
        "PRN",
        "AUX.tar.gz",
        "NUL",
        "nul.txt",
        "COM0",
        "COM1",
        "com9.log",
        "COM\u{B9}",
        "com\u{B2}.txt",
        "LPT0",
        "LPT1",
        "lpt9.txt",
        "LPT\u{B3}.txt",
        "CONIN$",
        "conin$.log",
        "CONOUT$.txt",
        "nul ",
        "nul .txt",
        "report.pdf:hidden",
        "a/b",
        "a\\b",
        "a<b",
        "a>b",
        "a\"b",
        "a|b",
        "a?b",
        "a*b",
        "tab\t",
        "trailing.",
        "trailing ",
        "space .",
        " ",
        "C:report.pdf",
        "\\\\server\\share",
        "report.pdf::$DATA",
        &long,
    ] {
        assert!(FileName::new(bad).is_err(), "{bad:?}");
    }
}
