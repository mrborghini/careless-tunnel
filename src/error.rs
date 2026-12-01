use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Cli(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("authentication failed")]
    Authentication,
    #[error("connection failed: {0}")]
    Connection(String),
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("{0}")]
    Other(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl From<quinn::ConnectionError> for Error {
    fn from(value: quinn::ConnectionError) -> Self {
        Self::Connection(value.to_string())
    }
}

impl From<quinn::WriteError> for Error {
    fn from(value: quinn::WriteError) -> Self {
        Self::Connection(value.to_string())
    }
}

impl From<quinn::ReadExactError> for Error {
    fn from(value: quinn::ReadExactError) -> Self {
        Self::Connection(value.to_string())
    }
}
