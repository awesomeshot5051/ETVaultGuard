# ETVaultGuard

A desktop application (Java 25 and JavaFX) for secure sign-in and account administration, built to grow into an
encrypted file vault and password manager. It signs in against its own API server over HTTPS, and your password
never leaves your computer.

**Current version: 11.1.** See [CHANGELOG.md](CHANGELOG.md) for what is in it and [ROADMAP.md](ROADMAP.md) for what is planned.

## Important: this is a full refactoring

Version 10.0 was a complete rewrite; 11.0 adds email, two-step verification and passkeys and is paired with ETVaultGuard API server 3.0.0. The old server no longer exists,
so **older versions of ETVaultGuard will not work**. They cannot sign in, and there is no upgrade path for old accounts
or data. Install version 11.0 or later.

## What works today

- **Sign-in** with a key derived on your computer (Argon2id). The server never sees the password, locks accounts after
  repeated failures, and answers every failed attempt the same way.
- **Accounts:** exactly one SuperAdmin, administrators, and standard users, each with their own dashboard. People can
  register themselves if the SuperAdmin allows it (open, or with approval).
- **Email and two-step verification:** an email address on every account, confirmed with a 6-digit code inside the program; authenticator apps, one-time recovery codes and passkeys (Apple, Google, Windows Hello, password managers); administrators can require it; optional passwordless sign in with a passkey.
- **Administration:** manage users, create users with a generated temporary password, access control (permissions per
  kind of account or per user, named permission sets, new permissions), password policy, switch user, deletion
  requests, log viewer, folder scanner.
- **Updates:** the program checks for a newer release at start and can require an update.
- **The vault:** an encrypted file explorer on this computer. Encrypt files and whole folders (they stay folders), browse,
  rename, move, copy, search, and keep a trash. Edit text in the built-in editor, view pictures, or open a file in your own program
  and have your changes saved back automatically. Each file gets its own random key, wrapped under a vault key that your
  password protects (Argon2id). On disk everything has a random name and the folder tree is itself encrypted. The files never leave
  your computer and the server cannot read anything; it keeps only the wrapped vault key. There is no password recovery yet.
  See [docs/CRYPTO.md](docs/CRYPTO.md).
- **Security model:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) says plainly what is protected, against whom, and what is not. The
  program refuses weak password-protection settings from a server and remembers what each account last used.
- **One data folder:** logs, vaults, updates and temporary files are all in `<home>/EnglandTechnologies/ETVaultGuard`.
- **Not yet:** the password manager and settings (the dashboard buttons say so), a recovery key, backups to a location you
  choose, and optional server-side sync.

## How it is put together

| Part | What it is |
|---|---|
| `vault-core` | Code with no screens: key derivation, the vault's cryptography (key slots, file encryption), password policy, password generator, logging. |
| `vault-app` | The JavaFX program: screens, the API client, update checking, packaging. |
| [ETVaultGuard API](https://github.com/awesomeshot5051/apiserver) (separate repository) | The Spring Boot API server and its MariaDB database. |

How the screens are organized is in [docs/UI_STRUCTURE.md](docs/UI_STRUCTURE.md). The exact conversation between the
program and the server, including the key derivation and test vectors, is in
[docs/API.md](docs/API.md).

## Requirements

- To run from source or build: JDK 25 (Gradle finds it).
- To run a built package: the Windows installer needs nothing else (it carries its own Java). The Linux packages need
  Java 25 or newer installed.
- A reachable ETVaultGuard API server.

## Running it

```
./gradlew :vault-app:run
```

The program reads `config.properties` from the folder it is started in, on top of its built-in defaults. The settings
you are most likely to change:

```
# The API server (must be https).
server.url=https://api.example.com

# Only for a development server with a self-signed certificate: trust exactly this certificate file.
server.ca-file=/path/to/dev-certificate.pem

# Update checking.
update.check-enabled=false
```

All settings and their defaults are in `vault-app/src/main/resources/default-config.properties`. Never put passwords or
keys in this file; the program does not need any.

## Tests

```
./gradlew test
```

No server and no Docker are needed for the client tests. [docs/TESTING.md](docs/TESTING.md) says what is covered. The server's
own tests (which use Docker) are in its repository.

## Building a release

The version is set once, in `gradle.properties`.

```
./gradlew BuildFull          # everything, into dist/<version>/
./gradlew BuildWindows       # installer and portable folder
./gradlew BuildLinux         # .deb and .rpm
```

Needs Launch4J and NSIS for Windows, and the bundled Windows Java runtime. Details, the other packages, and how to publish
the release on GitHub are in [docs/BUILD.md](docs/BUILD.md).

## Security notes

- The password is never sent anywhere and never stored. Only a key derived from it leaves the computer.
- The server is the authority for what a user may do. What the program hides or shows is a convenience.
- Updates are downloaded over HTTPS, and when the release notes publish a SHA-256 the file is checked against it before it is run.
- Report a security problem privately, see [SECURITY.md](SECURITY.md), instead of opening a public issue.

## License

ETVaultGuard is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE.md). You may use it, modify it
and submit pull requests. You may not sell it or sell access to it, or use it commercially. Copies and derived works must
keep the copyright notice and the license (see the "Notices" section of the license), which is how credit is kept.
This is not an OSI open-source license.
