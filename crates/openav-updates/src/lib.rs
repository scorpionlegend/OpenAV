//! Secure malware definition updates for OpenAV.
//!
//! An update is a signed manifest plus a signature database:
//!
//! ```text
//! {
//!   "schema": 1,
//!   "database_version": "2026.12.18",
//!   "file": "openav.sigdb",
//!   "size": 1234,
//!   "sha256": "<64 hex characters>",
//!   "signature": "<128 hex characters>"
//! }
//! ```
//!
//! The Ed25519 signature covers the version, file name, size, and digest.
//! Applying an update verifies the signature against a caller-supplied
//! trusted public key, checks size and digest, validates the database with
//! [`openav_signatures`], writes it atomically, and keeps the previous
//! generation for rollback.
//!
//! Transport is abstracted by [`UpdateSource`]. A directory source is
//! implemented for offline and mirror-style updates; an HTTPS source is a
//! transport integration on top of the same verified pipeline.

pub mod http;
pub mod install;
pub mod keygen;
pub mod manifest;
pub mod source;
pub mod trust;

pub use http::HttpSource;
pub use install::{
    AppliedUpdate, CURRENT_DATABASE, PREVIOUS_DATABASE, STATE_FILE, UpdateCheck, UpdateState,
    apply_update, check_update, installed_state, rollback,
};
pub use keygen::{GeneratedKeys, generate_keypair};
pub use manifest::{
    MANIFEST_SCHEMA, UpdateManifest, parse_public_keys, parse_signing_key, sign_manifest,
    sign_manifest_with_next,
};
pub use source::{DirectorySource, UpdateSource};
pub use trust::{TrustStore, TrustedKey};
