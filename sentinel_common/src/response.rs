use serde::{Deserialize, Serialize};

pub type ResponseError = i32;

pub struct ResponseErrors {}
impl ResponseErrors {
    pub const OK: ResponseError = 0;
    pub const FILE_ERROR: ResponseError = -1;
    pub const INVALID_SECURITY_DESCRIPTOR: ResponseError = -2;
    pub const OWNERSHIP: ResponseError = -3;
    pub const PERMISSIONS: ResponseError = -4;
    pub const ACL: ResponseError = -5;
    pub const UNLOCK_ERROR: ResponseError = -6;
    pub const LOCK_ERROR: ResponseError = -7;
    pub const BAD_PASSWORD: ResponseError = -8;

    pub const BAD_REQUEST: ResponseError = -400;
    pub const SERVER_ERROR: ResponseError = 500;
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Status {
    pub error: ResponseError,
    pub message: String,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum Response {
    Status(Status),
    Pong
}
