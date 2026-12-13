use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("destination mailbox missing")]
    TryCreate,
    #[error("unsupported search charset")]
    Charset,
    #[error("storage worker unavailable")]
    Busy,
    #[error("invalid input: {0}")]
    Invalid(&'static str),
    #[error("resource not found or disabled")]
    Missing,
    #[error("already exists or instance locked")]
    Conflict,
    #[error("insufficient disk space")]
    Space,
    #[error("account quota exceeded")]
    Quota,
    #[error("inconsistent data or unsupported schema")]
    Integrity,
    #[error("database operation failed")]
    Database(#[source] rusqlite::Error),
    #[error("local I/O failed ({0})")]
    Io(std::io::ErrorKind),
    #[error("password processing failed")]
    Auth,
}

impl Error {
    pub fn code(&self) -> u8 {
        match self {
            Self::Invalid(_) => 2,
            Self::Missing => 3,
            Self::Conflict => 4,
            Self::Busy | Self::Space | Self::Quota | Self::Io(_) | Self::Database(_) => 5,
            _ => 1,
        }
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::AlreadyExists => Self::Conflict,
            std::io::ErrorKind::NotFound => Self::Missing,
            kind => Self::Io(kind),
        }
    }
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::QueryReturnedNoRows => Self::Missing,
            rusqlite::Error::SqliteFailure(ref err, _)
                if matches!(
                    err.extended_code.get(),
                    rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                        | rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
                ) =>
            {
                Self::Conflict
            }
            _ => Self::Database(e),
        }
    }
}
