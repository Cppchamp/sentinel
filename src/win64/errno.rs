use crate::win64::pipe::PipeError;
use sea_orm::DbErr;
use sentinel_common::response::{ResponseError, ResponseErrors, Status};
use std::fmt;
use std::fmt::{Debug, Display};
use std::string::FromUtf16Error;
use thiserror::Error;
use windows_core::Error;

#[derive(Error, Debug)]
pub enum ServiceError {
    #[error("{0}")]
    FileLocker(#[from] FileLockerError),
    #[error("Windows service error: {0}")]
    WindowsService(#[from] windows_service::Error),
    #[error("{0}")]
    WorkerPanic(String),
    #[error("WinAPI error: {0}")]
    WinError(#[from] windows::core::Error),
    #[error("Ctrl-C handler error: {0}")]
    CtrlC(#[from] ctrlc::Error),
    #[error("Process does not have sufficient privileges.")]
    InsufficientPrivileges(String),
    #[error("{0}")]
    SetupError(String),
}
#[derive(Error, Debug)]
pub enum FileLockerError {
    #[error("WinAPI error: {0}")]
    WinError(#[from] windows::core::Error),
    #[error("Windows service error: {0}")]
    WindowsService(#[from] windows_service::Error),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    PipeError(#[from] PipeError),
    #[error("{0}")]
    ClientError(#[from] ClientError),
    #[error("{0}")]
    UtfConversionError(#[from] FromUtf16Error),
    #[error("{0}")]
    DbError(#[from] DbErr),
    #[error("{0}")]
    PasswordHashError(argon2::password_hash::Error),
}
impl From<argon2::password_hash::Error> for FileLockerError {
    fn from(value: argon2::password_hash::Error) -> Self {
        Self::PasswordHashError(value)
    }
}

#[derive(Debug, Error)]
pub struct ClientError {
    #[source]
    cause: Option<Box<dyn std::error::Error + Send + Sync>>,
    pub kind: ResponseErrorKind,
}

impl Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.cause {
            Some(cause) => write!(f, "{}: {}", self.kind, cause),
            None => write!(f, "{}", self.kind),
        }
    }
}
impl Into<ClientError> for ResponseErrorKind {
    fn into(self) -> ClientError {
        ClientError {
            cause: None,
            kind: self,
        }
    }
}
impl ClientError {
    pub fn from_win32(kind: ResponseErrorKind) -> Self {
        Self {
            cause: Some(Box::new(Error::from_win32())),
            kind,
        }
    }
    pub fn from_error(
        err: Box<dyn std::error::Error + Send + Sync>,
        kind: ResponseErrorKind,
    ) -> Self {
        Self {
            cause: Some(err),
            kind,
        }
    }
}
impl Into<FileLockerError> for ResponseErrorKind {
    fn into(self) -> FileLockerError {
        FileLockerError::ClientError(self.into())
    }
}

#[derive(Debug, Clone, Copy, Eq)]
pub struct ResponseErrorKind {
    pub error: ResponseError,
    pub message: &'static str,
}

impl ResponseErrorKind {
    pub fn new(error: ResponseError, message: &'static str) -> Self {
        Self { error, message }
    }
}
impl Display for ResponseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error, self.message)
    }
}
impl PartialEq for ResponseErrorKind {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
    }
}

impl Into<Status> for ResponseErrorKind {
    fn into(self) -> Status {
        Status {
            error: self.error,
            message: self.message.to_owned(),
        }
    }
}

macro_rules! error {
    ($name:ident, $err:expr, $msg:expr) => {
        pub const $name: Self = Self {
            error: $err,
            message: $msg,
        };
    };
}

impl ResponseErrorKind {
    error!(OK, ResponseErrors::OK, "Success");
    error!(
        SV_INTERNAL_ERROR,
        ResponseErrors::SERVER_ERROR,
        "Internal server error."
    );
    error!(
        CL_FILE_ERROR,
        ResponseErrors::FILE_ERROR,
        "Could not open requested file because it doesn't exist, client disconnected, or another error occurred."
    );
    error!(
        CL_INVALID_SECURITY_DESCRIPTOR,
        ResponseErrors::INVALID_SECURITY_DESCRIPTOR,
        "Provided file does not have a valid security descriptor."
    );
    error!(
        CL_OWNERSHIP,
        ResponseErrors::OWNERSHIP,
        "Client does not own requested file"
    );
    error!(
        CL_PERMISSIONS,
        ResponseErrors::PERMISSIONS,
        "Client has insufficient permissions"
    );
    error!(CL_ACL, ResponseErrors::ACL, "ACL error");
    error!(
        CL_UNLOCK_ERROR,
        ResponseErrors::UNLOCK_ERROR,
        "Could not unlock specified file"
    );

    error!(
        CL_LOCK_ERROR,
        ResponseErrors::UNLOCK_ERROR,
        "Could not lock specified file"
    );
    error!(
        CL_BAD_PASSWORD,
        ResponseErrors::BAD_PASSWORD,
        "Wrong password"
    );
}
