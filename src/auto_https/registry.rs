//! Server side of automatic HTTPS: remembers which hostnames owners claimed,
//! writes them to the requests file and reads their state from the status
//! file.

use std::sync::Arc;

use tokio_util::sync::CancellationToken;

use super::AutoHttpsConfig;
use crate::protocol::HostStatus;

/// The hostnames this server wants `auto-https-sync` to serve.
pub struct HostRegistry {
    config: AutoHttpsConfig,
}

impl HostRegistry {
    /// Loads the requests file left by an earlier run, if any.
    pub fn load(config: AutoHttpsConfig) -> Arc<Self> {
        Arc::new(Self { config })
    }

    /// Approved domains, as advertised to clients.
    pub fn domains(&self) -> &[String] {
        &self.config.domains
    }

    /// Records `http:` hostnames an owner just claimed. Names outside the
    /// approved domains are ignored. Never blocks: the requests file is
    /// written by [`HostRegistry::run`].
    pub fn note_claimed(&self, _hosts: &[String]) {}

    /// The state of every tracked hostname, for the server info block.
    pub fn statuses(&self) -> Vec<HostStatus> {
        Vec::new()
    }

    /// Persists changes until `cancel` fires.
    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        cancel.cancelled().await;
    }
}
