# Testing the client

Run everything: `./gradlew test`. No Docker and no server are needed. HTML reports are in
`vault-core/build/reports/tests/test/` and `vault-app/build/reports/tests/test/`.

## What is covered

| Module | Class | What it proves |
|---|---|---|
| vault-core | `ClientKeyDerivationTest` | The three published test vectors from the API reference (including the 64 MiB one), Unicode normalization, keys are wiped on close, bad salts refused. The server's tests check the same vectors, so the two sides cannot drift apart. |
| vault-core | `KdfParametersTest` | A hostile server cannot ask for absurd memory, time or threads. |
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
