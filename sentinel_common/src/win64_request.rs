use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PlatformRequest {}
#[derive(Debug, Clone, Serialize, Deserialize)]

pub enum WindowsRequest {
    Request(crate::request::Request),
    PlatformSpecific(PlatformRequest),
}
