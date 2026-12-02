//! How this device enters Tor: directly, or only through bridges the person
//! supplied. Bridge lines are checked by Arti's own parser; each pluggable
//! transport a line names runs from an absolute program path the person gave,
//! so no program is ever looked up on `PATH`.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]

use arti_client::config::{BridgeConfigBuilder, PtTransportName, TransportId};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The most bridge lines one vault keeps.
pub const MAX_BRIDGES: usize = 32;
/// The most transport programs one vault keeps.
pub const MAX_PROGRAMS: usize = 8;
/// The longest single line accepted, in bytes.
pub const MAX_LINE_BYTES: usize = 2048;

/// The one way this device's Tor client reaches the network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TorEntry {
    /// Straight to Tor's public relays.
    Direct,
    /// Only through these bridges. If none works, Tor stays unreachable.
    Bridges(Bridges),
}

/// A non-empty set of bridges, each of whose transports has a program.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bridges {
    lines: Vec<Bridge>,
    /// Each program and the transports it provides, in the order given.
    programs: Vec<(PathBuf, Vec<PtTransportName>)>,
}

/// One bridge line as the person wrote it, with the configuration Arti
/// parsed and built from it.
#[derive(Clone, Debug)]
pub(crate) struct Bridge {
    line: String,
    config: BridgeConfigBuilder,
}

impl Bridge {
    pub(crate) fn config(&self) -> &BridgeConfigBuilder {
        &self.config
    }
}

/// `config` is parsed from `line`, so the line alone identifies a bridge.
impl PartialEq for Bridge {
    fn eq(&self, other: &Self) -> bool {
        self.line == other.line
    }
}

impl Eq for Bridge {}

#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
pub enum BridgeError {
    #[error("Add at most {MAX_BRIDGES} bridges.")]
    TooManyBridges,
    #[error("Add at most {MAX_PROGRAMS} bridge programs.")]
    TooManyPrograms,
    #[error("Bridge line {0} is too long.")]
    LongLine(usize),
    #[error("Bridge line {0} is not a bridge Vor can use. Copy it exactly as you received it.")]
    Bridge(usize),
    #[cfg_attr(unix, error("Program line {0} needs a transport name, a space, then the program’s full path, like “obfs4 /path/to/lyrebird”."))]
    #[cfg_attr(windows, error("Program line {0} needs a transport name, a space, then the program’s full path, like “obfs4 C:\\Tor\\lyrebird.exe”."))]
    ProgramLine(usize),
    #[cfg_attr(
        unix,
        error("Program line {0} needs the program’s full path, starting from the top folder.")
    )]
    #[cfg_attr(
        windows,
        error(
            "Program line {0} needs the program’s full path, starting from the drive, like C:\\."
        )
    )]
    RelativeProgram(usize),
    #[error("“{0}” has more than one program. Keep one line for it.")]
    DuplicateTransport(String),
    #[error("Bridge line {line} uses {transport}. Add the program that runs {transport}.")]
    MissingProgram { line: usize, transport: String },
    #[error("Add your bridge lines too, or clear the programs.")]
    ProgramsWithoutBridges,
    #[error("No program was found at {}.", .0.display())]
    ProgramNotFound(PathBuf),
}

impl TorEntry {
    /// Read the person's bridge lines and program lines, one per line. Blank
    /// lines are ignored; both empty means direct.
    ///
    /// # Errors
    /// Returns a [`BridgeError`] for too many or malformed lines, invalid
    /// program paths, duplicate transport providers, missing providers, or
    /// programs supplied without bridges.
    pub fn parse(bridges: &str, programs: &str) -> Result<Self, BridgeError> {
        let lines = numbered(bridges);
        let program_lines = numbered(programs);
        if lines.len() > MAX_BRIDGES {
            return Err(BridgeError::TooManyBridges);
        }
        if program_lines.len() > MAX_PROGRAMS {
            return Err(BridgeError::TooManyPrograms);
        }
        let mut providers = HashMap::new();
        let mut programs = Vec::new();
        for (number, line) in program_lines {
            let (path, transports) = program(number, line)?;
            for transport in &transports {
                if providers.insert(transport.clone(), number).is_some() {
                    return Err(BridgeError::DuplicateTransport(transport.to_string()));
                }
            }
            programs.push((path, transports));
        }
        if lines.is_empty() {
            return if programs.is_empty() {
                Ok(Self::Direct)
            } else {
                Err(BridgeError::ProgramsWithoutBridges)
            };
        }
        let mut accepted = Vec::new();
        for (number, line) in lines {
            let bridge = bridge(number, line)?;
            if let Some(transport) = pluggable(number, &bridge.config)? {
                if !providers.contains_key(&transport) {
                    return Err(BridgeError::MissingProgram {
                        line: number,
                        transport: transport.to_string(),
                    });
                }
            }
            accepted.push(bridge);
        }
        Ok(Self::Bridges(Bridges {
            lines: accepted,
            programs,
        }))
    }

    /// `parse`, for settings this device is about to use: every program
    /// must also be a file here.
    ///
    /// # Errors
    /// Propagates [`Self::parse`] errors and returns `ProgramNotFound` if a
    /// configured program is not a file on this device.
    pub fn check(bridges: &str, programs: &str) -> Result<Self, BridgeError> {
        let entry = Self::parse(bridges, programs)?;
        if let Self::Bridges(bridges) = &entry {
            for (program, _) in bridges.programs() {
                if !program.is_file() {
                    return Err(BridgeError::ProgramNotFound(program.to_owned()));
                }
            }
        }
        Ok(entry)
    }

    /// The bridge lines, one per line, as `parse` reads them back.
    #[must_use]
    pub fn bridges_text(&self) -> String {
        match self {
            Self::Direct => String::new(),
            Self::Bridges(bridges) => bridges
                .lines
                .iter()
                .map(|bridge| bridge.line.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }

    /// The program lines, one per line, as `parse` reads them back.
    #[must_use]
    pub fn programs_text(&self) -> String {
        match self {
            Self::Direct => String::new(),
            Self::Bridges(bridges) => bridges
                .programs
                .iter()
                .map(|(path, transports)| {
                    let names: Vec<String> = transports.iter().map(ToString::to_string).collect();
                    format!("{} {}", names.join(","), path.display())
                })
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }
}

impl Bridges {
    pub(crate) fn lines(&self) -> &[Bridge] {
        &self.lines
    }

    /// Every program this entry may start, with the transports it provides.
    pub fn programs(&self) -> impl Iterator<Item = (&Path, &[PtTransportName])> {
        self.programs
            .iter()
            .map(|(path, transports)| (path.as_path(), transports.as_slice()))
    }
}

fn numbered(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(index, line)| (index.saturating_add(1), line.trim()))
        .filter(|(_, line)| !line.is_empty())
        .collect()
}

/// A bridge line that Arti parses and builds into a bridge.
fn bridge(number: usize, line: &str) -> Result<Bridge, BridgeError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(BridgeError::LongLine(number));
    }
    let config: BridgeConfigBuilder = line.parse().map_err(|_| BridgeError::Bridge(number))?;
    config.build().map_err(|_| BridgeError::Bridge(number))?;
    Ok(Bridge {
        line: line.to_owned(),
        config,
    })
}

/// The pluggable transport a bridge uses, if any.
fn pluggable(
    number: usize,
    config: &BridgeConfigBuilder,
) -> Result<Option<PtTransportName>, BridgeError> {
    let Some(raw) = config.get_transport().filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    let id: TransportId = raw.parse().map_err(|_| BridgeError::Bridge(number))?;
    Ok(id.into_pluggable())
}

/// `name[,name…] /absolute/path`; the path may contain spaces.
fn program(number: usize, line: &str) -> Result<(PathBuf, Vec<PtTransportName>), BridgeError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(BridgeError::ProgramLine(number));
    }
    let (names, path) = line
        .split_once(char::is_whitespace)
        .ok_or(BridgeError::ProgramLine(number))?;
    let path = PathBuf::from(path.trim());
    if !path.is_absolute() {
        return Err(BridgeError::RelativeProgram(number));
    }
    let mut transports = Vec::new();
    for name in names.split(',') {
        let id: TransportId = name.parse().map_err(|_| BridgeError::ProgramLine(number))?;
        let name = id
            .into_pluggable()
            .ok_or(BridgeError::ProgramLine(number))?;
        if transports.contains(&name) {
            return Err(BridgeError::DuplicateTransport(name.to_string()));
        }
        transports.push(name);
    }
    Ok((path, transports))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const OBFS4: &str = "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
    pub(crate) const SNOWFLAKE: &str = "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://snowflake-broker.example/ fronts=cdn.example ice=stun:stun.example:3478 utls-imitate=hellorandomizedalpn";
    pub(crate) const PLAIN: &str = "Bridge 192.0.2.66:443 316E643333645F6D79216558614D3931657A5F5F";
    #[cfg(unix)]
    pub(crate) const PROGRAMS: &str =
        "obfs4 /opt/tor/lyrebird\nsnowflake /Applications/Tor Browser.app/snowflake-client";
    #[cfg(unix)]
    const SNOWFLAKE_CLIENT: &str = "/Applications/Tor Browser.app/snowflake-client";
    #[cfg(unix)]
    const LYREBIRD: &str = "/opt/tor/lyrebird";
    #[cfg(unix)]
    const OTHER: &str = "/opt/tor/other";
    #[cfg(windows)]
    pub(crate) const PROGRAMS: &str = "obfs4 C:\\Tor\\lyrebird.exe\nsnowflake C:\\Program Files\\Tor Browser\\snowflake-client.exe";
    #[cfg(windows)]
    const SNOWFLAKE_CLIENT: &str = "C:\\Program Files\\Tor Browser\\snowflake-client.exe";
    #[cfg(windows)]
    const LYREBIRD: &str = "C:\\Tor\\lyrebird.exe";
    #[cfg(windows)]
    const OTHER: &str = "D:\\other.exe";

    #[test]
    fn empty_settings_connect_directly() {
        assert_eq!(TorEntry::parse("", ""), Ok(TorEntry::Direct));
        assert_eq!(TorEntry::parse(" \n\n", "\n"), Ok(TorEntry::Direct));
    }

    #[test]
    fn obfs4_snowflake_and_plain_bridges_read_back_exactly() {
        let lines = format!("{OBFS4}\n\n  {SNOWFLAKE}\n{PLAIN}");
        let entry = TorEntry::parse(&lines, PROGRAMS).unwrap();
        assert_eq!(
            entry.bridges_text(),
            format!("{OBFS4}\n{SNOWFLAKE}\n{PLAIN}")
        );
        assert_eq!(entry.programs_text(), PROGRAMS);
        assert_eq!(
            TorEntry::parse(&entry.bridges_text(), &entry.programs_text()).unwrap(),
            entry
        );
        let TorEntry::Bridges(bridges) = entry else {
            panic!("bridges expected")
        };
        let programs: Vec<_> = bridges.programs().collect();
        assert_eq!(programs[1].0, Path::new(SNOWFLAKE_CLIENT));
        assert_eq!(
            programs[1].1,
            ["snowflake".parse::<PtTransportName>().unwrap()]
        );
    }

    #[test]
    fn invalid_lines_are_refused_with_their_line_number() {
        assert_eq!(
            TorEntry::parse(&format!("{PLAIN}\nnot a bridge"), ""),
            Err(BridgeError::Bridge(2))
        );
        assert_eq!(
            TorEntry::parse("obfs4 192.0.2.55:38114 nothex", PROGRAMS),
            Err(BridgeError::Bridge(1))
        );
        assert_eq!(
            TorEntry::parse(&format!("{PLAIN}\n{}", "x".repeat(MAX_LINE_BYTES + 1)), ""),
            Err(BridgeError::LongLine(2))
        );
        let many = vec![PLAIN; MAX_BRIDGES + 1].join("\n");
        assert_eq!(TorEntry::parse(&many, ""), Err(BridgeError::TooManyBridges));
    }

    #[test]
    fn every_transport_needs_exactly_one_absolute_program() {
        assert_eq!(
            TorEntry::parse(&format!("{PLAIN}\n{OBFS4}"), ""),
            Err(BridgeError::MissingProgram {
                line: 2,
                transport: "obfs4".into()
            })
        );
        assert_eq!(
            TorEntry::parse(OBFS4, "obfs4 lyrebird"),
            Err(BridgeError::RelativeProgram(1))
        );
        assert_eq!(
            TorEntry::parse(OBFS4, LYREBIRD),
            Err(BridgeError::ProgramLine(1))
        );
        assert_eq!(
            TorEntry::parse(OBFS4, &format!("obfs4 {LYREBIRD}\nobfs4 {OTHER}")),
            Err(BridgeError::DuplicateTransport("obfs4".into()))
        );
        assert_eq!(
            TorEntry::parse("", &format!("obfs4 {LYREBIRD}")),
            Err(BridgeError::ProgramsWithoutBridges)
        );
        let shared = TorEntry::parse(OBFS4, &format!("obfs4,webtunnel {LYREBIRD}")).unwrap();
        assert_eq!(
            shared.programs_text(),
            format!("obfs4,webtunnel {LYREBIRD}")
        );
    }

    #[test]
    fn checked_settings_need_every_program_on_this_device() {
        let directory = std::env::temp_dir().join(format!("vor-bridges-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let program = directory.join("lyrebird");
        let missing = directory.join("absent");
        std::fs::write(&program, b"").unwrap();
        let installed = format!("obfs4 {}", program.display());
        assert_eq!(
            TorEntry::check(OBFS4, &installed),
            TorEntry::parse(OBFS4, &installed)
        );
        assert_eq!(
            TorEntry::check(OBFS4, &format!("obfs4 {}", missing.display())),
            Err(BridgeError::ProgramNotFound(missing))
        );
        assert_eq!(
            TorEntry::check(OBFS4, &format!("obfs4 {}", directory.display())),
            Err(BridgeError::ProgramNotFound(directory.clone()))
        );
        assert_eq!(TorEntry::check("", ""), Ok(TorEntry::Direct));
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A Windows program path starts at a drive or share; a path from the
    /// current drive's root or relative to a drive's current folder is not
    /// a full path.
    #[cfg(windows)]
    #[test]
    fn windows_programs_need_a_drive_or_share() {
        for relative in [
            "obfs4 \\Tor\\lyrebird.exe",
            "obfs4 C:Tor\\lyrebird.exe",
            "obfs4 /opt/tor/lyrebird",
        ] {
            assert_eq!(
                TorEntry::parse(OBFS4, relative),
                Err(BridgeError::RelativeProgram(1))
            );
        }
        let shared = TorEntry::parse(OBFS4, "obfs4 \\\\server\\tools\\lyrebird.exe").unwrap();
        assert_eq!(
            shared.programs_text(),
            "obfs4 \\\\server\\tools\\lyrebird.exe"
        );
    }
}
