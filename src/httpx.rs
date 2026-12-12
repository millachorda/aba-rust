//! The HTTP client every module uses (Go: `net/http` default client).
//!
//! Like Go on Windows: certificates are checked against the Windows store
//! (SChannel through `native-tls`), so TLS-inspecting proxies trusted by the
//! machine work, and `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` are honoured.

use std::sync::Arc;
use std::time::Duration;

/// A client with an overall timeout per request.
pub fn agent(timeout: Duration) -> anyhow::Result<ureq::Agent> {
    let tls = native_tls::TlsConnector::new()?;
    Ok(ureq::AgentBuilder::new()
        .tls_connector(Arc::new(tls))
        .try_proxy_from_env(true)
        .timeout(timeout)
        .build())
}

#[cfg(test)]
mod tests {
    #[test]
    fn builds() {
        super::agent(std::time::Duration::from_secs(1)).unwrap();
    }
}
