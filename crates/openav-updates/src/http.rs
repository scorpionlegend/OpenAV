//! HTTP(S) update transport.
//!
//! Transport only: bytes from this source are still signature-verified,
//! size-checked, and validated before they are installed. `https` is required
//! for non-loopback hosts; plain `http` is allowed only for loopback
//! addresses so local mirrors and tests work without TLS.

use std::io::Read;
use std::time::Duration;

use openav_core::{OpenAvError, Result};
use ureq::Agent;

use crate::manifest::{MAX_MANIFEST_BYTES, UpdateManifest, validate_file_name};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Reads updates over HTTP(S) from a base URL.
#[derive(Clone)]
pub struct HttpSource {
    base: String,
    agent: Agent,
}

impl HttpSource {
    /// Creates a source for `base_url`, for example
    /// `https://updates.example.com/openav`.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::Update`] when the URL scheme is not allowed.
    pub fn new(base_url: impl Into<String>) -> Result<Self> {
        let base = base_url.into();
        validate_url(&base)?;
        let config = Agent::config_builder()
            .timeout_global(Some(REQUEST_TIMEOUT))
            // Do not follow redirects: an https source must not be silently
            // downgraded to another origin. Point the source at the final URL.
            .max_redirects(0)
            .max_redirects_will_error(true)
            .build();
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            agent: config.into(),
        })
    }

    /// Base URL without a trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base
    }

    fn fetch(&self, name: &str, limit: u64) -> Result<Vec<u8>> {
        let url = format!("{}/{}", self.base, name);
        let response = self.agent.get(&url).call().map_err(|error| {
            OpenAvError::update(format!("update request to {url} failed: {error}"))
        })?;

        let mut body = response.into_body();
        let reader = body.as_reader();
        let mut buffer = Vec::new();
        reader
            .take(limit.saturating_add(1))
            .read_to_end(&mut buffer)?;
        if buffer.len() as u64 > limit {
            return Err(OpenAvError::update(format!(
                "update file '{name}' exceeds the {limit} byte limit"
            )));
        }
        Ok(buffer)
    }
}

impl crate::source::UpdateSource for HttpSource {
    fn read_manifest(&self) -> Result<Vec<u8>> {
        self.fetch("manifest.json", MAX_MANIFEST_BYTES)
    }

    fn read_database(&self, manifest: &UpdateManifest) -> Result<Vec<u8>> {
        validate_file_name(&manifest.file)?;
        self.fetch(
            &manifest.file,
            openav_signatures::database::MAX_DATABASE_BYTES,
        )
    }
}

impl std::fmt::Debug for HttpSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSource")
            .field("base", &self.base)
            .finish()
    }
}

fn validate_url(url: &str) -> Result<()> {
    if url.trim().is_empty() {
        return Err(OpenAvError::update("update URL must not be empty"));
    }
    if url_is_allowed(url) {
        Ok(())
    } else {
        Err(OpenAvError::update(
            "update URL must use https (http is only allowed for loopback addresses)",
        ))
    }
}

fn url_is_allowed(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("https://") || is_loopback_http(&lower)
}

fn is_loopback_http(lower: &str) -> bool {
    lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]")
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    use super::HttpSource;
    use crate::manifest::UpdateManifest;
    use crate::source::UpdateSource;

    fn serve_once(body: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = stream.read(&mut request);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        });
        (format!("http://{address}"), handle)
    }

    #[test]
    fn requires_https_except_loopback() {
        assert!(HttpSource::new("https://updates.example.com/openav").is_ok());
        assert!(HttpSource::new("http://127.0.0.1:8080").is_ok());
        assert!(HttpSource::new("http://updates.example.com").is_err());
        assert!(HttpSource::new("ftp://updates.example.com").is_err());
        assert!(HttpSource::new("").is_err());
    }

    #[test]
    fn reads_manifest_over_http() {
        let body = b"openav-sigdb 1\n".to_vec();
        let expected = body.clone();
        let (base, server) = serve_once(body);

        let source = HttpSource::new(base).unwrap();
        assert_eq!(source.read_manifest().unwrap(), expected);
        server.join().unwrap();
    }

    #[test]
    fn rejects_database_name_traversal_before_requesting() {
        let source = HttpSource::new("https://updates.example.com").unwrap();
        let manifest = UpdateManifest {
            schema: 1,
            database_version: "test".to_string(),
            file: "../escape.sigdb".to_string(),
            size: 1,
            sha256: "ab".repeat(32),
            next_public_key: None,
            signature: "cd".repeat(64),
        };
        assert!(source.read_database(&manifest).is_err());
    }
}
