# Roadmap

Plans, not promises. Order and scope can change. Shipped changes are in [CHANGELOG.md](CHANGELOG.md).

## Next: the vault and the password manager

- **Vault.** Encrypt and decrypt files and folders on the client. Keys derive from the password (`encKey`, see
  [docs/API.md](docs/API.md)) and never leave the computer. Needs the vault storage API on the server.
- **Password manager.** Entries stored as client-side encrypted data, with a generator and strength meter (the generator
  and policy already exist in `vault-core`).
- **Key re-wrapping.** Changing the password must re-wrap whatever `encKey` protects. This is a prerequisite for shipping
  the vault.
- **Settings.** User-level preferences (timeouts, theme, update checks). The dashboard button exists and is disabled.

## Then

- **Password recovery** that does not give the server access to user data.
- **Install-key request signing**, binding a session to an installation. The server columns already exist.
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
- A generic database or query interface in the client.
