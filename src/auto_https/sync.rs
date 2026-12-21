//! `careless-tunnel auto-https-sync`: the root helper that turns the requests
//! file into certificates and Nginx sites and records each hostname's state.

use super::SyncConfig;
use crate::error::{Error, Result};

/// Runs one synchronization pass.
pub async fn run(_config: SyncConfig) -> Result<()> {
    Err(Error::Other("auto-https-sync is not implemented".into()))
}
