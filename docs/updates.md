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

Trust files may contain several public keys; a manifest is accepted when any
one verifies.

1. Add the new public key to every distributed trust file while the old key
   is still active.
2. Wait for consumers to adopt the updated trust file.
3. Start signing with the new key.
4. Remove the old key after the transition.

There is no automatic key distribution: shipping keys is an out-of-band step
by design. The built-in trust anchor compiled into the CLI can only rotate
through a new release, so keep the current key active until users upgrade.

## Current channel contents

The channel currently serves the built-in EICAR test signature database as
version `2026.12.18`. It exists to exercise the verified update path, not to
provide meaningful malware coverage yet.
