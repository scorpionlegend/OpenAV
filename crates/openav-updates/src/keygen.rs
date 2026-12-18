//! Update signing key generation.
//!
//! The private key is written to a new file with owner-only permissions on
//! Unix and is never printed. Existing keys are never overwritten.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use openav_core::{OpenAvError, Result};
use rand_core::OsRng;

/// Default private key file name.
pub const PRIVATE_KEY_FILE: &str = "openav-update.key";

/// Default public key file name.
pub const PUBLIC_KEY_FILE: &str = "openav-update.pub";

/// Paths and public material produced by [`generate_keypair`].
#[derive(Debug, Clone)]
pub struct GeneratedKeys {
    /// Private signing key (hex seed, owner-only permissions).
    pub private_key: PathBuf,
    /// Trusted public key file (hex, with comments).
    pub public_key: PathBuf,
    /// Public key as hexadecimal text.
    pub public_key_hex: String,
}

/// Generates a new Ed25519 update key pair in `directory`.
///
/// # Errors
///
/// Returns an error when the directory cannot be created or either key file
/// already exists.
pub fn generate_keypair(directory: &Path) -> Result<GeneratedKeys> {
    fs::create_dir_all(directory)?;
    let signing_key = SigningKey::generate(&mut OsRng);

    let private_key = directory.join(PRIVATE_KEY_FILE);
    let public_key = directory.join(PUBLIC_KEY_FILE);

    write_private_key(
        &private_key,
        openav_core::hex::encode(signing_key.as_bytes()).as_bytes(),
    )?;

    let public_key_hex = openav_core::hex::encode(signing_key.verifying_key().as_bytes());
    fs::write(
        &public_key,
        format!("# OpenAV update public key\n{public_key_hex}\n"),
    )
    .map_err(|error| {
        let _ = fs::remove_file(&private_key);
        OpenAvError::from(error)
    })?;

    Ok(GeneratedKeys {
        private_key,
        public_key,
        public_key_hex,
    })
}

fn write_private_key(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ed25519_dalek::SigningKey;

    use super::generate_keypair;
    use crate::manifest::parse_public_keys;

    fn temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "openav-keygen-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn generated_keys_are_consistent() {
        let directory = temp_dir("consistent");
        let generated = generate_keypair(&directory).unwrap();

        let public_text = fs::read_to_string(&generated.public_key).unwrap();
        let keys = parse_public_keys(&public_text).unwrap();
        assert_eq!(keys.len(), 1);

        let private_hex = fs::read_to_string(&generated.private_key).unwrap();
        let private_bytes = openav_core::hex::decode_exact::<32>(private_hex.trim()).unwrap();
        let signing_key = SigningKey::from_bytes(&private_bytes);
        assert_eq!(signing_key.verifying_key(), keys[0]);

        // A second generation must not overwrite existing keys.
        assert!(generate_keypair(&directory).is_err());

        let _ = fs::remove_dir_all(directory);
    }

    #[cfg(unix)]
    #[test]
    fn private_key_permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let directory = temp_dir("permissions");
        generate_keypair(&directory).unwrap();
        let mode = fs::metadata(directory.join(super::PRIVATE_KEY_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(directory);
    }
}
