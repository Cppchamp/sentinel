use sea_orm::Database;
use sea_orm::{DatabaseConnection, DbErr};
use tokio::time::{Duration, sleep};
use tracing::warn;

pub async fn connect(
    url: &str,
    max_retries: u32,
    retry_sleep: Duration,
) -> Result<DatabaseConnection, DbErr> {
    let mut retry = 0u32;

    loop {
        match Database::connect(url).await {
            Ok(conn) => {
                return Ok(conn);
            }
            Err(e) => {
                if retry < max_retries {
                    warn!(
                        "Could not connect to database... {:?}, retrying in {} seconds",
                        e,
                        retry_sleep.as_secs()
                    );
                    sleep(retry_sleep).await;
                } else {
                    warn!("Max database connect retries exceeded. Exiting.");
                    return Err(e);
                }
                retry += 1;
            }
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbBigInt(u64);
impl DbBigInt {
    pub fn as_u64(&self) -> u64 {
        self.0
    }
}

impl From<i64> for DbBigInt {
    fn from(v: i64) -> Self {
        Self(u64::from_ne_bytes(v.to_ne_bytes()))
    }
}

impl From<u64> for DbBigInt {
    fn from(v: u64) -> Self {
        Self(v)
    }
}

impl From<DbBigInt> for i64 {
    fn from(v: DbBigInt) -> i64 {
        i64::from_ne_bytes(v.0.to_ne_bytes())
    }
}

impl From<DbBigInt> for u64 {
    fn from(v: DbBigInt) -> u64 {
        v.0
    }
}
