# Roadmap

Plans, not promises. Order and scope can change. Shipped changes are in [CHANGELOG.md](CHANGELOG.md).

## Shipped in 12.1

- **Sign-in that cannot be replayed, and sessions tied to this computer** (the v2 login, API server 3.2.0): the client signs a fresh challenge
  instead of sending a key that is the same every time, registration and account creation use it, and a session is bound to a key kept on this
  computer. Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what it does not do (the key file is unencrypted, the database can still be
  guessed against for a vault account, a restart allows replay for up to a minute). Passkey-alone sign-in now asks the approver to type a code.

## Next: the password manager, backups and settings

- **Vault: shipped in 12.0.** Files are encrypted on this computer and stay there, as real folders
  behind an encrypted index; the server holds only the key slots (see [docs/CRYPTO.md](docs/CRYPTO.md) and section 11 of
  [docs/API.md](docs/API.md)). What is still missing is below.
- **Backup location** (a user setting). Choose a place the person owns, such as a NAS or their own cloud storage, and how
  often the encrypted files are copied there. It only copies **to** the location; the server stays out of the data path.
  A restore option comes later.
- **Password manager.** Entries stored as client-side encrypted data, with a generator and strength meter (the generator
  and policy already exist in `vault-core`).
- **Settings.** User-level preferences (timeouts, theme, update checks). The dashboard button exists and is disabled.

## Then

- **Server-side sync** (a later paid feature). Ciphertext goes to object storage, and the API only hands out short-lived
  upload and download links, so file data never touches the API host. Needs quotas and billing. The setting
  (`vault.sync.enabled` on the server) and the `sync.available` field are wired up and switched off.
- **Recovery slot** (built: a recovery key the user keeps, as one more key slot; see docs/CRYPTO.md section 4.1). The password slot can be repaired with the recovery key, and the password can be changed with it when the current password no longer opens the slot (client 12.1). Still missing: resetting a forgotten account password, because the recovery key opens the vault only (see docs/RECOVERY_AND_ACCOUNT_SECRET_PLAN.md).
- **Device secret** (opt-in hardening). A secret kept on this computer is mixed into the key that wraps the vault key, so a
  stolen server database cannot be attacked offline without it. The slot format already has a flag for it. It needs the
  recovery slot first, and a vault with it cannot be opened on a second computer unless the secret is copied over.
- **A user-held account secret** mixed into the vault key slot (opt-in, after the recovery slot). It is the one change that would stop a thief of
  the server's database from guessing a vault account's password offline; nothing shipped does (see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).
- **A new authentication protocol based on OPAQUE (13.0).** A separate protocol alongside the v2 login, so the stretching cost belongs to the
  client. It does not protect the vault key slot (that chain stays). Design and the conditions for starting (an audited library, or an independent
  review of the 4.x line, above all) are in [docs/OPAQUE.md](docs/OPAQUE.md).
- **Protect the install key** (built for the system keyring: libsecret on Linux has been run; see docs/CRYPTO.md section 11.5). Still to do: run and
  test the Windows and macOS keyring code and the Windows and macOS key-file code, which have never been run; decide on the Flatpak permission for
  the Secret Service; a hardware-backed, non-exportable key (TPM or Secure Enclave) was judged too much work for the gain.
- **Make the passkey-alone sign-in harder to trick**: tie the poll token to the key that started it, and show a code on both screens.
- **Password recovery** that does not give the server access to user data.
- **Password reset by email.** Accounts now have an email address that can be verified; the reset itself is not built yet.
- **Manage Database replacement.** The old screen was removed for security reasons. Replace it with typed
  administration screens backed by API endpoints, for example an audit view.
- **Installer signing** for Windows, to remove SmartScreen warnings.
- **Normal-user Windows install.** The executable currently requests administrator rights; check whether this is still needed.
- **Flatpak.** Verify the build and add a Java runtime to it.
- **macOS package.** The updater already knows the `.pkg` file type; no build exists yet.

## Under consideration

- Localized interface text.
- Accessibility pass (keyboard navigation, screen readers).
- Export of the local logs for support.

## Not planned

- Obfuscation of the application.
- Any feature that sends the password or `encKey` to the server.
- Storing file contents on the server. The server keeps only key slots.
- A generic database or query interface in the client.
