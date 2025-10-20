use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LockInfo {
    pub path: String,
    pub password: String
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Request {
    Lock(LockInfo),
    Unlock(LockInfo),
    Ping,
    End,
}
