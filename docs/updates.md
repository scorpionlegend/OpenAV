# Update channel

OpenAV verifies signature-database updates with Ed25519-signed manifests.
This repository hosts a public update channel on GitHub Pages:

- **Channel:** <https://scorpionlegend.github.io/OpenAV/updates>
- **Manifest:** `manifest.json`
- **Database:** `openav.sigdb`
- **Public key:** `openav-update.pub`

## Trust model

The signature protects the database from tampering, but it is only as good
as the public key you trust. The copy in `docs/updates/` is published for
convenience; for real protection, obtain the key out of band and keep your own
copy. Anyone who controls both the update host and your trusted key file can
serve arbitrary definitions.

The manifest signature covers the database version, file name, size, and
SHA-256. The database is additionally validated by the signature-database
parser before installation.

## Applying an update

The channel URL and its trust key are compiled into the CLI, so no flags are
needed:

```sh
openav update check
openav update apply
openav update status
```

Override the source or trust file for mirrors and custom deployments:

```sh
openav update check --source ./mirror --public-key ./trusted.pub
openav update apply --source https://mirror.example.com/openav --public-key ./trusted.pub --data-dir ./openav-data
```

Without `--data-dir` the platform default directory is used. Scans use the
installed database when `--data-dir` points at the same location (an explicit
`--signatures` path still wins).

HTTPS is required for non-loopback sources; plain HTTP is accepted only for
loopback testing. Redirects are refused so transport cannot be silently
downgraded. Update contents are still treated as untrusted until the
signature, size, digest, and database format all validate.

## Publishing an update (maintainers)

The private signing key never belongs in this repository (`.gitignore`
excludes `*.key`).

1. Generate a key pair once and back it up offline:
   ```sh
   openav update keygen --output /secure/keys
   ```
2. Replace `docs/updates/openav.sigdb` with the new database and sign it:
   ```sh
   openav update sign \
     --source docs/updates \
     --private-key /secure/keys/openav-update.key \
     --version 2026.12.18
   ```
3. Commit `docs/updates/manifest.json`, `docs/updates/openav.sigdb`, and (when
   rotating) the public key. GitHub Pages serves them over HTTPS.

## Key rotation

Two mechanisms work together.

### Signed transitions (automatic)

A schema 2 manifest can carry `next_public_key`, covered by the signature.
When `openav update apply` installs such an update, it adds that key to the
trust store at `<data dir>/updates/trusted-keys.json`. Future updates signed
by the successor key verify automatically, with no flags or manual
distribution.

The trust store is protected with owner-only permissions on Unix (0600 file,
0700 directory); on Windows it inherits user-profile ACLs. Anyone who can
write it can defeat update verification, so protect it and back it up.

### Manual trust files

`--public-key` accepts a file with several keys (blank lines and `#` comments
allowed); a manifest verifies when any key matches. Use this for initial
setup, recovery, and overlapping trust during a transition.

### Rotation procedure

1. Generate the successor key (`openav update keygen --output <dir>`) and keep
   the private key offline.
2. Publish an update signed by the current key with
   `--next-key <successor-public-hex>`.
3. Clients that apply it trust the successor automatically.
4. Start signing with the successor key.
5. Revoke the old key (`openav update trust remove <old>`) after the
   transition.

`openav update trust list` shows stored keys and `openav update trust add`
exists for recovery.

### Limits

- Initial trust is still out of band: a key must already be trusted.
- A stolen current key can authorize an attacker's successor; revocation and
  incident response are manual.
- The compiled-in channel anchor can only change through a new release.

## Current channel contents

The channel currently serves the built-in EICAR test signature database as
version `2026.12.18`. It exists to exercise the verified update path, not to
provide meaningful malware coverage yet.
