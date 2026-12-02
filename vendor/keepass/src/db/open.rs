use thiserror::Error;

use crate::{
    config::DatabaseVersion,
    db::Database,
    format::{
        kdb::parse_kdb,
        kdbx3::{decrypt_kdbx3, parse_kdbx3},
        kdbx4::{decrypt_kdbx4, parse_kdbx4},
        DatabaseVersionParseError,
    },
    DatabaseKey,
};

/// Bounds on what opening a database may allocate and how deeply its XML may nest.
///
/// A database is a compressed XML document, so a small file can decompress to a very large
/// payload, and its groups can nest as deeply as the file says; parsing them recurses once per
/// level. The defaults fit any database KeePass or KeePassXC writes. An application that opens
/// files from others can lower them with [OpenLimits::with_max_payload_size] and
/// [OpenLimits::with_max_xml_depth] and pass them to [Database::parse_with_limits].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenLimits {
    max_payload_size: usize,
    max_xml_depth: usize,
}

impl OpenLimits {
    /// The default bound on the decompressed payload: 1 GiB.
    pub const DEFAULT_MAX_PAYLOAD_SIZE: usize = 1 << 30;

    /// The default bound on XML nesting, counted in elements from the document root: 64.
    ///
    /// Parsing recurses once per level; 64 levels stay within a 2 MiB thread stack, the
    /// standard library's default, in an unoptimized build. KeePass groups rarely nest ten deep.
    pub const DEFAULT_MAX_XML_DEPTH: usize = 64;

    /// The largest decompressed payload, in bytes, including each compressed attachment.
    pub fn with_max_payload_size(mut self, bytes: usize) -> Self {
        self.max_payload_size = bytes;
        self
    }

    /// The deepest XML nesting, counted in elements from the document root.
    pub fn with_max_xml_depth(mut self, depth: usize) -> Self {
        self.max_xml_depth = depth;
        self
    }

    /// The largest decompressed payload, in bytes
    pub fn max_payload_size(&self) -> usize {
        self.max_payload_size
    }

    /// The deepest XML nesting, in elements
    pub fn max_xml_depth(&self) -> usize {
        self.max_xml_depth
    }
}

impl Default for OpenLimits {
    fn default() -> Self {
        Self {
            max_payload_size: Self::DEFAULT_MAX_PAYLOAD_SIZE,
            max_xml_depth: Self::DEFAULT_MAX_XML_DEPTH,
        }
    }
}

/// A bound in [OpenLimits] that a database went past
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum LimitExceeded {
    /// The decompressed payload, or a compressed attachment, is larger than the limit
    #[error("the decompressed payload is larger than {limit} bytes")]
    PayloadSize {
        /// The limit, in bytes
        limit: usize,
    },

    /// The XML document nests deeper than the limit
    #[error("the XML document nests deeper than {limit} elements")]
    XmlDepth {
        /// The limit, in elements
        limit: usize,
    },
}

impl Database {
    /// Parse a database from a std::io::Read
    pub fn open(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        Database::parse(data.as_ref(), key)
    }

    /// Parse a database from a byte slice
    pub fn parse(data: &[u8], key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        Database::parse_with_limits(data, key, OpenLimits::default())
    }

    /// Parse a database from a byte slice, refusing one that goes past `limits`
    pub fn parse_with_limits(
        data: &[u8],
        key: DatabaseKey,
        limits: OpenLimits,
    ) -> Result<Database, DatabaseOpenError> {
        let database_version = DatabaseVersion::parse(data)?;

        match database_version {
            DatabaseVersion::KDB(_) => parse_kdb(data, &key),
            DatabaseVersion::KDB2(_) => Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => parse_kdbx3(data, &key, &limits),
            DatabaseVersion::KDB4(_) => parse_kdbx4(data, &key, &limits),
        }
    }

    /// Helper function to load a database into its internal XML chunks
    pub fn get_xml(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Vec<u8>, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        let database_version = DatabaseVersion::parse(data.as_ref())?;

        let data = match database_version {
            DatabaseVersion::KDB(_) => return Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB2(_) => return Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => decrypt_kdbx3(data.as_ref(), &key, &OpenLimits::default())?.2,
            DatabaseVersion::KDB4(_) => decrypt_kdbx4(data.as_ref(), &key, &OpenLimits::default())?.3,
        };

        // the caller asked for the plaintext, so it is handed over as it is
        Ok(crate::secret::into_inner(data))
    }

    /// Get the version of a database without decrypting it
    pub fn get_version(source: &mut dyn std::io::Read) -> Result<DatabaseVersion, DatabaseOpenError> {
        let mut data = vec![0; DatabaseVersion::get_version_header_size()];
        source.read_exact(&mut data)?;
        let version = DatabaseVersion::parse(data.as_ref())?;
        Ok(version)
    }
}

/// Errors that can occur when opening a database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseOpenError {
    /// I/O errors that can occur while reading the database from the source
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// An unexpected end of file was encountered while reading the database
    #[error("Unexpected end of file")]
    UnexpectedEof,

    /// Errors related to parsing the database version from the file header
    #[error(transparent)]
    VersionParse(#[from] DatabaseVersionParseError),

    /// Attempted to open a database with an unsupported version
    #[error("Unsupported database version")]
    UnsupportedVersion,

    /// Errors related to the database key, such as incorrect keys
    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    /// Errors related to decryption
    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    /// Errors related to parsing the database format
    #[error(transparent)]
    Format(#[from] DatabaseFormatError),

    /// The database goes past a bound in [OpenLimits]
    #[error(transparent)]
    Limit(#[from] LimitExceeded),
}

impl From<crate::compression::DecompressError> for DatabaseOpenError {
    fn from(error: crate::compression::DecompressError) -> Self {
        match error {
            crate::compression::DecompressError::Io(error) => DatabaseOpenError::Io(error),
            crate::compression::DecompressError::TooLarge { limit } => {
                DatabaseOpenError::Limit(LimitExceeded::PayloadSize { limit })
            }
        }
    }
}

/// Format-specific database parsing errors
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseFormatError {
    /// Errors related to parsing KDB files
    #[error(transparent)]
    Kdb(#[from] crate::format::kdb::KdbOpenError),

    /// Errors related to parsing KDBX3 files
    #[error(transparent)]
    Kdbx3(#[from] crate::format::kdbx3::Kdbx3OpenError),

    /// Errors related to parsing KDBX4 files
    #[error(transparent)]
    Kdbx4(#[from] crate::format::kdbx4::Kdbx4OpenError),
}
