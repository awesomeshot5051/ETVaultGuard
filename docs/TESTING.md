# Testing the client

Run everything: `./gradlew test`. No Docker and no server are needed. HTML reports are in
`vault-core/build/reports/tests/test/` and `vault-app/build/reports/tests/test/`.

## What is covered

| Module | Class | What it proves |
|---|---|---|
| vault-core | `ClientKeyDerivationTest` | The three published test vectors from the API reference (including the 64 MiB one), Unicode normalization, keys are wiped on close, bad salts refused. The server's tests check the same vectors, so the two sides cannot drift apart. |
| vault-core | `KdfParametersTest` | A hostile server cannot ask for absurd memory, time or threads. |
| vault-app | `VaultServiceFlowTest`, `VaultCacheTest`, `DataMigrationTest` | Set up sends a slot that opens with the right password and never the password, `encKey` or the vault key; wrong passwords open nothing and are slowed down; offline unlock from the local copy; a password change sends a new slot that opens with the new password and holds the same vault key (caught before sending if the current password is wrong, not sent if the slots cannot be read); the local copy survives damage and cannot be pointed outside its folder; the move from the 12.0 layout never overwrites and runs once. |
| vault-app | `VaultStoreTest` | The vault as a file explorer (see [CRYPTO.md](CRYPTO.md) section 8): a folder is added as a real folder with its contents; files and folders together; merging; links skipped; on disk only random names and nothing readable; names, rename, move rules (no folder into itself, conflicts numbered), copy that shares nothing with the original, trash, restore, empty, search; progress counts files and bytes against totals known up front; cancel keeps what was done; decrypting several files and folders together restores the structure, never overwrites, leaves the trash out, cleans names; a damaged file is reported and the rest go on; no plaintext left in scratch; crashes between the container and the index writes are recovered under `Recovered`; a damaged index falls back to the backup or asks for a rebuild and keeps the damaged files; hostile index content (paths that escape, loops, duplicates) is repaired; one writer at a time; listing while adding. |
| vault-app | `EditSessionsTest`, `SecureDeleteTest` | Editing in other programs with a fake program: a change saved in place or by replacing the file comes back by itself, a file still being written is not saved half-written, Done and lock save first and remove the copy, a failed final save keeps the copy, a file deleted meanwhile is reported, what a crash left is offered back and saved under Recovered, other accounts' leftovers are never touched; overwrite-then-delete, trees, links never followed, originals never include the vault or anything containing it. |
| vault-app | `SteganographyTest`, `TextDocumentTest`, `FileTemplatesTest`, `PathSelectionAndFormatTest` | Hidden text and files in pictures (non-ASCII, capacity, no false hits on plain pictures, replacing, PNG round trip, hostile headers) and in text; line endings and byte order marks kept; a binary or non-UTF-8 file refused by the editor; starter text of new files; a file inside a chosen folder is not added twice; sizes and progress wording. |
| vault-core | `KdfPolicyTest`, `CommonPasswordsTest` | The floor for server-supplied Argon2 settings (passes and memory, never lanes; unknown versions refused; hard bounds kept); the common-password rules: listed passwords, a word with a few digits or symbols around it, substitutions, repeated chunks and keyboard runs are refused, while passphrases of ordinary words, random passwords and 20,000 random generated ones are never refused. |
| vault-app | `KdfGuardTest`, `KdfDowngradeFlowTest` | A server asking for cheap settings gets nothing: the client refuses before deriving, so **no login, vault or password-change request is sent**, and the password array is still wiped. Pins: recorded only after a success, weaker refused, stronger accepted and raised, per server and per normalized account name, the person's explicit acceptance, damaged or impossible pin files ignored, owner-only permissions. A new password and a new account cannot use weaker settings. |
| vault-core | `KeyWrapperTest`, `FileCryptoTest`, `DecryptToFileTest`, `MalformedInputFuzzTest`, `FormatVectorTest` | Key slots and file encryption (see [CRYPTO.md](CRYPTO.md)): round trips at segment boundaries and 50 MiB; every header byte, segment bit, truncation, reordering and header or body swap is refused; a slot moved to another user or relabelled does not open; unknown versions, types and flags are refused; `decryptToFile` leaves nothing at the target and no plaintext in scratch on failure, also across file systems; random garbage and oversized lengths never cause anything but a clean error; stored format-1 samples still open. `src/test/python/verify_vectors.py` opens the same samples with a different library (run by hand, needs the `cryptography` package). |
| vault-core | `PasswordGeneratorTest` | A generated password always satisfies the policy it was made for (many strict policies), uses every kind of character, never uses look-alike characters, never repeats, follows the policy's length, and fails loudly when a policy cannot be met. |
| vault-core | `PasswordPolicyTest`, `PasswordStrengthTest` | Length floor/ceiling, confirmation, composition rules, entropy minimum, strength levels. |
| vault-app | `ApiClientTest` | How every kind of server answer is read: errors map to the right typed error (including a server that does not know a path, which is what an out-of-date server answers), non-JSON answers name what came back, redirects are never followed, oversized answers are refused, an untrusted certificate is a TLS error, prelogin parameters outside the documented limits are refused, and what the client sends (methods, paths, headers, bodies). |
| vault-app | `LoginFlowTest` | Login, account creation, password change and switch user against a stub server that inspects the requests: the derived key is the contract vector, **the password never appears in any request**, password arrays are wiped on success, failure and when the server is unreachable. |
| vault-app | `VersionsTest`, `ReleaseNotesTest` | Which release is newer (including junk versions that must never count as newer), when "Update Required" makes an update mandatory (title, headings, first line; not deep in the body; not negated), the !IMPORTANT! section, the checksum lines. |
| vault-app | `UpdateCheckerTest`, `UpdateDownloaderTest` | Reading the release service (every failure means "no update", drafts and pre-releases ignored) and downloading the installer against a stub: token handling, checksum mismatch, refusal, empty file, cancellation, nothing left behind. |
| vault-app | `AppConfigTest` | Only https URLs, timeout limits. |
| vault-app | `VersionTest` | The version inside the program is the one in `gradle.properties`. |
| vault-app | `DashboardRolesTest` | Which buttons each role's dashboard offers (switch user, system configuration and manage database are SuperAdmin only). |

## How the client tests talk to a "server"

`StubServer` (test code) is a throwaway HTTPS server with a certificate it generates itself. A test
programs its answer for `METHOD /path` and afterwards inspects what the client sent. No real server,
database or network is involved, so the tests are fast and repeatable.

## What is not covered

The JavaFX screens (layout, clicks). They are checked by looking at them. The logic they depend on
is in the tested classes above. Behavior that needs the real server and database is covered by the
server's integration tests (`docs/TESTING.md` in the API repository).
