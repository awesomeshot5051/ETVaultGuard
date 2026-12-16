# Login v2: fixing the replayable login credential

> **Implementation status (client 12.1, server 3.2.0).** Phase I (I1 to I9) is implemented. Phase R and Phase C (OPAQUE), the account secret
> and the recovery slot are not. Where the code differs from the plan below, the code and [API.md](API.md) section 12 are authoritative:
> `allow-unbound-sensitive` defaults to `true` (the plan said `false`), strict rules apply to every unbound session, the install thumbprint is
> taken from the verified proof and is no longer a body field, a v2 registration and `POST /v2/users` exist, the old registration is
> refused when the old login is off, a damaged `scheme-pins.json` fails closed, and a passkey-alone sign-in needs an approval code
> and a confirmation. Claims below marked "UNVERIFIED" were not all closed; what is still open is stated in
> [THREAT_MODEL.md](THREAT_MODEL.md) and [API.md](API.md) section 12. The text that follows is the plan as it was approved.

Status when written: analysis and plan only. No production code was written or changed in either repo (client `ETVaultGuard`, server `ETVaultGuardAPI`).
On approval, step 0 of the execution is to copy this file to `docs/LOGIN_V2_PLAN.md` in the client repo (and nothing else).
Nothing below was run against a server. Every claim I could not verify is marked **UNVERIFIED**.

## 0. Decisions already taken (from your answers)

1. Target: OPAQUE (RFC 9807) through Rust `opaque-ke`, for login only. The vault chain stays unchanged.
2. Interim: signature challenge-response (candidate A), kept only because it fixes replay sooner and leaves the chain alone. Section 5 says how much of it is thrown away.
3. The Ed25519 public key is stored in the clear. A nullable key-id column is added so sealing can be added later. No document may claim database-only protection for accounts that have a vault (section 1.4 explains why).
4. Session binding: DPoP structure (RFC 9449) on every authenticated request, with the strict-fallback rules from your note (section 6).
5. Migration: `upgrade_pending`, v1 refused only after the first successful v2 login, admin list of accounts still on v1, a server switch to turn v1 off, no fixed cutoff date.
6. The export_key chain is rejected (section 4.3). A user-held account secret is evaluated as the way to close the slot guessing path (section 7).

## 1. Step 1 findings: what the code does today

### 1.1 Your problem statement, restated after reading the code

- The client derives `master = Argon2id(NFKC(password), salt, params)`, then `authKey = HKDF-SHA256(master, info "etvg-auth-v1")` (`vault-core/.../crypto/ClientKeyDerivation.java`). The value depends only on password, salt and params, so it is the same at every login until the password changes.
- Login sends `{"username","authKey"}` and nothing else (`AuthController.login`, `AuthService.login`). The server never sends anything fresh, so the message is a complete credential. Whoever sees it once can send it again and get a session.
- The server stores `Argon2id(authKey text)` as a PHC string and compares in constant time. A correct key is not a failure, so it clears the counters (`users.recordSuccess`). Rate limits and lockout slow down guessing. They do nothing against replay of a correct key.
- The session token is 32 random bytes, stored as SHA-256, bearer only. Stealing it replays the session until the 15 minute idle or 12 hour absolute limit. The 5 minute MFA token is the same kind of bearer value.
- Where the code agrees with your description: all of the above.

### 1.2 Where the code disagrees with, or adds to, the description

1. **The proxy is real.** `application.yaml` says the server listens on `127.0.0.1:8443` and that "a Cloudflare tunnel (cloudflared) on this machine is the only thing that reaches the server from outside". A TLS-terminating intermediary sits in production today. It sees every request, response, token and slot in plaintext. Channel binding (RFC 5929 tls-server-end-point, RFC 9266 tls-exporter) cannot work: the client sees Cloudflare's certificate and the origin sees its own. JSSE also has no exporter API (**UNVERIFIED** for JDK 25; I found none).
2. **`authKey` is used in far more places than login.** Register, create user (`AccountService`), change password (current and new), `Reauthenticator.require` (email change, authenticator app begin and disable, recovery codes, passkey begin and delete, passwordless toggle, switch user) and `PUT /v1/vault/slots`. Client side: `ApiClient`, `PasswordService`, `SecurityService`, `VaultApi`, `AdminApi`, `SwitchUserService`, `AccountService`. A v2 that only replaces login leaves the replayable key alive in all of these.
3. **No pepper.** `ServerHasher` is `Argon2PasswordEncoder` with a random 16 byte salt and no secret input (defaults m=19456 KiB, t=2, p=1, `VaultProperties.Verifier`). `ServerSecrets` derives subkeys for the username hash, fake prelogin salt and profile, MFA secret box, recovery codes, email codes and WebAuthn handles. None is used for the login verifier.
4. **A database thief already has a cheaper verifier than the login hash.** `vault_slots.wrapped` is the vault key under AES-GCM, keyed from `encKey`, which comes from the same Argon2id output. Guess check cost: one client Argon2id plus two HKDF plus one AES-GCM open. The login hash path costs the same plus one server Argon2id. So for any account with a vault, protecting or sealing the login verifier does not stop database-only guessing, and a TLS-terminating proxy sees the slot on every upload and download. `docs/OPAQUE.md` ("an attacker with the database alone cannot test guesses at all") is true only if the slot key also depends on the OPRF seed, which is the export_key chain I recommend against (section 4.3). `docs/API.md` 11.1 and `THREAT_MODEL.md` already name wrapped keys as guessing material, so this is an inconsistency inside the docs, not a new bug. **I told you earlier that sealing "stops database-only theft from enabling guessing". That was wrong for vault accounts.** Your answer (store in the clear) is consistent with the corrected facts.
5. **`install_id` is never written.** `sessions.install_id` and `login_attempts.install_id` exist (`varchar(64)`, V1 baseline). `SessionRepository.insert` and `LoginAttemptRepository` never set them. A base64url SHA-256 thumbprint is 43 characters and fits.
6. **Sessions are created in exactly two places:** `SessionIssuer.issue` (password, MFA and passkey flows) and `AdminService` line 649 (switch user). Binding only has to be threaded through those two.
7. **Small doc drift.** `API.md` 3.3 says "exactly one Argon2 verification". On success, a changed verifier setting causes a second Argon2id (`needsRehash` then `hasher.hash`). The two `API.md` copies differ only in their header sentence, as intended.
8. **Prelogin returns the real salt and params for any existing account**, including disabled, pending and passkey-only ones, and a deterministic fake for unknown names. Any v2 challenge endpoint must keep that exact property.

### 1.3 What a database thief can and cannot do today

Cannot: log in (cannot invert `Argon2id(authKey)`), read a file, name, folder name or the vault key.
Can: read salt and Argon2 params for every account, then guess passwords offline against `auth_hash` or, cheaper, against `vault_slots.wrapped`. Cost per guess is one client Argon2id (default 3 passes, 64 MiB, 4 lanes) plus small extras. A weak password falls quickly. A strong one does not.

### 1.4 Does anything in v1 prevent replay?

No. There is no server nonce, no timestamp, no channel binding, no per-request signature. Counters, lockout and rate limits apply to wrong keys only. Verified by reading `AuthService.login`, `Reauthenticator`, `SessionIssuer`.

## 2. Step 2: candidates

Rows are the ones you asked for. "Proxy" means a TLS-terminating intermediary that can also relay live traffic. Every candidate that returns a bearer token in the login response is exposed to a live-relaying proxy until the session is bound (section 6). That is separate from the login choice.

### A. Ed25519 challenge-response (RFC 8032, HKDF RFC 5869, Argon2id RFC 9106, pattern of ISO/IEC 9798-3 two-pass unilateral authentication with the verifier's identity inside the signed text)

| Question | Answer |
|---|---|
| Replay by a network observer | None. Single-use random challenge, 60 s life, signature covers label, version, server id, canonical username, challenge, public key, install key thumbprint. |
| Replay by a proxy | A captured login cannot be replayed. A live relay still gets the session token from the response, unless the session is bound. The proxy also sees the public key at registration, upgrade and password change, which is an offline guessing verifier (the slot is another, section 1.2 item 4). |
| What a hostile server learns in one login | A signature over its own challenge, domain separated by the label, so it is not usable elsewhere. No password-equivalent. It can guess offline from the stored public key, as can a thief. |
| Database thief, offline | Can guess: one client Argon2id plus one HKDF plus one point multiplication per guess. About a quarter cheaper than the v1 login hash path (the server Argon2id layer disappears; estimate from default settings, not measured). For vault accounts the slot path already costs the same, so nothing new is lost there. Honest: all non-PAKE options leave this. |
| Who chooses the stretching cost | Server returns salt and params as in v1. Client floor, pins and version check (`KdfGuard`) stay. Not fixed by A. |
| Vault chain | Unchanged. One new HKDF label `etvg-sign-v2` off the same `master`. `encKey`, slot KEK and vault key are untouched. |
| Username enumeration | Challenge endpoint returns deterministic fake salt and params and stores a real-looking challenge for unknown names. Uniform `401 invalid_credentials`. One signature verification and one database commit per failure, so timing is equal. |
| Round trips and state | 2 (challenge, login), like prelogin plus login. One `auth_exchanges` row per challenge, consumed atomically. |
| Migration | At a completed v1 login the client registers the public key, protected by the v1 `currentAuthKey` re-authentication that change-password already uses. |
| Implementation size | Small. Estimate: server 700 to 1000 lines plus tests, client 400 to 600 plus tests. |
| Outside review | Transcript encoding, challenge store atomicity, uniform failure and timing, the upgrade state machine. No new library. |

### B. SCRAM-SHA-256 style (RFC 5802, RFC 7677) with Argon2id replacing PBKDF2

| Question | Answer |
|---|---|
| Replay by a network observer | None (fresh nonces in the proof). |
| Replay by a proxy | None from a capture. Live relay as for A. |
| What a hostile server (holding StoredKey) learns in one login | It computes `ClientKey = ClientProof XOR HMAC(StoredKey, AuthMessage)`, so it learns `ClientKey`, which is a full credential for this server. That is exactly property 3 in `OPAQUE.md` that we want gone. |
| Database thief, offline | Can guess offline against StoredKey. Cannot log in without ClientKey. |
| Who chooses the stretching cost | Server (salt and iteration count in the first server message). Same as A. |
| Vault chain | Unchanged if Argon2id output is split with HKDF as today. |
| Username enumeration | Needs a fake StoredKey path. Doable, same as A. |
| Round trips and state | 2 round trips, server state between. |
| Migration | Same as A. |
| Implementation size | Medium. Argon2id instead of PBKDF2 is a deviation from RFC 7677, so it is not "SCRAM-SHA-256" and loses the existing analysis. |
| Outside review | Higher than A. Not recommended. |

### C. OPAQUE (RFC 9807) with `opaque-ke`

| Question | Answer |
|---|---|
| Replay by a network observer | None. |
| Replay by a proxy | Nothing reusable to capture. Live relay still reaches the token response, so session binding is still needed. Bonus: the AKE session key can protect the token in the response (section 6.6). |
| What a hostile server learns in one login | Nothing about the password. It can test one guess per interaction by faking a server. |
| Database thief, offline | The OPAQUE record cannot be tested without the OPRF seed. **With the chain unchanged the slot is still a verifier**, so a vault account stays guessable offline from the database (section 4.3, section 7). |
| Who chooses the stretching cost | The client. Argon2id runs on the client over the OPRF output with a profile in client code, identified by a version. The server cannot lower it. This closes the downgrade problem for authentication. The slot derivation (chain unchanged) still uses the server-supplied params with the existing floor and pins. |
| Vault chain | Unchanged by decision. `export_key` is not used. |
| Username enumeration | `opaque-ke` 4.0 always creates a dummy record to address timing attacks (its changelog). Keep a deterministic fake per username keyed by the server secret. |
| Round trips and state | Login is 2 round trips (KE1, KE2, KE3), with server state (the expected client MAC and session key) between messages. Registration is 2 round trips. |
| Migration | From v1 or from A at a completed login, `upgrade_pending`, same pattern. No slot work because the chain is unchanged. |
| Implementation size | Large. A wrapper crate, a build pipeline, a host interface, server and client glue, the review. |
| Outside review | Highest: wrapper crate, the opaque-ke delta since the audit, its dependency tree, the build pipeline. |

### D. Keep v1, mitigate only

| Question | Answer |
|---|---|
| Replay by a network observer | Possible if TLS is broken. Unchanged otherwise. |
| Replay by a proxy | Possible, trivially, and the proxy exists in production. Removing it means abandoning the Cloudflare tunnel (an infrastructure decision). |
| What a hostile server learns | The full `authKey`. |
| Database thief, offline | As today. |
| Who chooses the stretching cost | Server, with floor and pins. |
| Vault chain | Unchanged. |
| Username enumeration | Unchanged. |
| Round trips and state | Unchanged. |
| Migration | None. |
| Implementation size | Tiny. |
| What stays unsolved | Everything in the problem statement. A rolling `authKey` (new verifier uploaded at each login) narrows the window but lets a replaying attacker rotate the credential first and lock the owner out. Short-lived tokens, rate limits and lockout do not touch a correct replayed key. |

Considered and rejected without a table: SRP-6a (RFC 5054) implemented by us on `BigInteger` (an unaudited protocol implementation, known pitfalls), and a pure Java OPAQUE (rejected by your constraint and by the gate in `OPAQUE.md`).

## 3. OPAQUE in detail

### 3.1 Which `opaque-ke` version the NCC Group audit covered, and what changed

Sources: [NCC Group report, 10 Dec 2021, v1.3](https://www.nccgroup.com/media/0uspzge5/_ncc_group_whatsappllc_opaque_report_2021-12-10_v13.pdf) (commissioned by WhatsApp), [opaque-ke README](https://github.com/meta/opaque-ke), [CHANGELOG](https://github.com/facebook/opaque-ke/blob/main/CHANGELOG.md), [release notes](https://github.com/facebook/opaque-ke/releases), [RFC 9807](https://www.rfc-editor.org/info/rfc9807/).

- Audited: **v0.5.0**, which implements draft 03 of the OPAQUE specification. The README says the findings were fixed by v1.2.0.
- Findings I could confirm: one High (validation of OPRF group elements on deserialization, fixed by rejecting the identity element and zero scalars) and a timing weakness in the 3DH transcript MAC comparison. The report notes later checks arrived with draft 05 and v0.6.0. I did not read the full findings table (**UNVERIFIED**: the exact list and severities).
- Since the audit: releases 0.6, 0.7, 1.x, 3.0 pre-releases, then **4.0.0 on 2025-10-23**, which synced with RFC 9807 (changelog: "no core protocol changes" claimed), added a SIGMA-I key exchange, removed the `KeGroup` type, always creates a dummy record (timing fix), added remote OPRF seed support, raised MSRV to 1.83, and made serde formats and `ServerSetup` incompatible with older ones. 4.0.1 fixed the docs build. RFC 9807 is a substantial rewrite of draft 03 at protocol level.
- **Consequence:** the README's "audited" describes a 2021 draft-03 implementation. I found no audit of the 4.x line (**UNVERIFIED**: absence of evidence only; check the repository and the vendors). Gate item 1 in `OPAQUE.md` ("an audited library, or an independent review of the one chosen") is **not met** by pointing at the NCC report. The plan therefore has a delta review (step R1).
- Not verified: the versions and audit status of its dependencies (`voprf`, `curve25519-dalek`, the Argon2 crate, `sha2`, `hkdf`, `p256`, `getrandom`).

### 3.2 Integration routes

Common to all routes: a small **wrapper crate** of ours exposes `register_start/finish`, `login_start/finish` (client) and the server-side counterparts. That wrapper is new unaudited code and part of the review. The KSF (Argon2id) and the entropy source are the two design choices that differ.

| | Route 1: native library through the foreign function API | Route 2: `opaque-ke` as WebAssembly in a pure Java runtime (Chicory) | Route 3: other |
|---|---|---|---|
| What it is | `cdylib` per OS and architecture, called with `java.lang.foreign` (Java 25 is already required, `--enable-native-access` is already in `applicationDefaultJvmArgs`). | One `.wasm` file, run by Chicory (pure Java, no JNI, no native code at runtime), ideally compiled to JVM bytecode at build time. | 3a out-of-process helper executable over stdin and stdout. 3b JNI (`jni` crate): no advantage over route 1 on Java 25. 3c a native Wasm runtime (Wasmtime, Wasmer) through route 1: native again. 3d GraalWasm: needs GraalVM or Truffle, heavy for a JavaFX fat jar. 3e pure Java OPAQUE: rejected by constraint. 3f Rust only on the server: not workable, the client half is the part that needs the library. |
| Targets to build | Windows x86_64 (and arm64 if supported), Linux x86_64 and aarch64 (glibc; deb, rpm, Arch, Flatpak), macOS x86_64 and arm64 (the updater already knows `.pkg`, no build exists). Server: Linux only. | One artifact for every OS and architecture, including the server. | 3a: same matrix as route 1, as executables. |
| Build | Rust cross-compilation or per-OS runners, MSVC toolchain, osxcross or a Mac runner. | One `wasm32` build in a pinned container. Wasm is deterministic, so a reproducible build is realistic. | 3a as route 1. |
| Pinning | Per-target hash constants, extracted to an owner-only directory and re-hashed before `SymbolLookup.libraryLookup`. Extraction of executable code to a user-writable place is a classic weakness (time-of-check to time-of-use). | One SHA-256 constant for the `.wasm` resource, verified when loaded. Nothing is written to disk if loaded from the jar. | 3a as route 1. |
| Signing | Authenticode for the DLL (the project has no Windows signing today, it is a roadmap item), macOS codesign and notarization with hardened runtime (library validation), nothing standard on Linux. | The jar and installers only, exactly as today. No per-OS code signing for this artifact. | 3a: same per-OS signing. |
| Update | The updater checks a SHA-256 "when the release notes publish one" (`docs/UI_STRUCTURE.md`). A native library makes that check load-bearing, so it must become mandatory and add a detached signature. | Same weakness exists for the jar today, but no new class of executable artifact. | As route 1. |
| Supply chain | `Cargo.lock`, `cargo vendor`, `cargo vet`, `cargo deny`, pinned toolchain via `rust-toolchain.toml`, multiple native builds to reproduce. | Same Rust side, one build. Plus the Java dependency on Chicory (Apache-2.0, Dylibso). It may be moving under the Bytecode Alliance under a new name (a [Bytecode Alliance post](https://bytecodealliance.org/articles/endive-and-the-next-chapter-of-webassembly-on-the-jvm) is titled "Endive and the Next Chapter of WebAssembly on the JVM"; status **UNVERIFIED**). | As route 1. |
| Memory-safety boundary | **Same address space as the vault key and the JVM.** A bug in the wrapper (pointer, length, lifetime) can read or corrupt anything in the process. | **Sandbox.** A bug in the wrapper or `opaque-ke` can touch only the module's linear memory. Chicory is memory-safe Java. The password and OPRF output sit in that memory, so use a fresh instance per operation and zero it. | 3a: separate process, strongest isolation, secrets cross a pipe. |
| Entropy | Rust `getrandom` uses the OS. Tests need a deterministic hook. | Wasm has no entropy. Options: WASI `random_get` (Chicory's WASI preview 1 lists it, [docs](https://chicory.dev/docs/usage/wasi/)), or no WASI at all and a host import `etvg_fill_random` backed by `SecureRandom`, with a `getrandom` custom backend (this needs a cfg flag at build time, **UNVERIFIED** for the current `getrandom` version used by `opaque-ke`). Preferred: host import, smaller capability surface, and a fixed seed for the RFC test vectors. | 3a: OS. |
| Where Argon2id runs | Inside Rust (the `argon2` crate) or by an upcall into Java. Upcalls are fiddly. A new implementation of Argon2id on the client. | Preferred: a **host import** `etvg_argon2id(input, params_id) -> output` implemented with `argon2-jvm`, which the client already uses (native libargon2 inside that jar). The wrapper's `Ksf` calls it. Parameters come from a client profile table, never from the server. Memory-hard work stays at native speed and out of Wasm. | 3a: inside Rust. |
| Performance | Native. | **UNVERIFIED, no benchmark found.** With Argon2id outside Wasm, what remains is a few scalar multiplications and hashes. The interpreter may be acceptable. The build-time compiler is "very fast" per the project. Must be measured. | 3a: native plus process start. |
| Feasibility risks | Per-OS CI, signing and notarization are real work for a one-person project. | Chicory WASI is "preview 1" and single-threaded. Large functions and Rust `std` features may fail on the interpreter or compiler (**UNVERIFIED**). Gradle integration of the build-time compiler: only a Maven plugin was found (**UNVERIFIED** for Gradle). | 3a: process lifecycle and packaging per OS. |

**Recommendation: route 2 first, route 1 as the fallback, both only after the spikes in section 8 (R2) pass.** Reasons: one artifact for all clients and the server, no per-OS code signing or notarization, a sandbox between the library and the vault key, and the host-import design keeps Argon2id and entropy under Java control. If the spike fails on performance or build integration, route 1 with the server using a Linux-only build is the fallback. For the server only, a Rust sidecar on a Unix socket (so the OPRF seed lives outside the Java process, which `opaque-ke` 4.0 supports through remote OPRF seed) is a later hardening, not part of the first cut.

### 3.3 Version negotiation (kept so the protocol can be replaced later)

- `GET`-free design: `POST /v2/auth/begin {"username","schemes":["opaque","sig"]}` returns `{"scheme":"sig","version":1,...}`. The server picks the best scheme the account supports and both sides understand. A later scheme is a new name, not a new URL.
- The chosen `scheme` and `version` are inside every signed transcript or AKE context, so a proxy cannot downgrade by editing the negotiation.
- The client keeps a per-server, per-account pin of the highest scheme it has completed (next to `kdf-pins.json`) and refuses to fall back below it. First contact has no pin, which is the same trust-on-first-use limit as the KDF floor, stated in the threat model.
- Passkey-only accounts and the passkey and MFA tokens are unaffected by scheme choice. They are covered by session binding.

## 4. Chain decisions

### 4.1 Interim A keeps the chain
`signKey seed = HKDF-SHA256(master, empty salt, info "etvg-sign-v2", 32)`. `master` and `encKey` are exactly as today. HKDF outputs with different `info` are independent, as `authKey` and `encKey` already are.

### 4.2 C keeps the chain by decision
OPAQUE authenticates. `encKey` still comes from its own client Argon2id over `(password, salt, params)` with the salt and params stored as today. Login and unlock stay two separate Argon2id runs, as now.

### 4.3 Why the export_key chain was rejected
Replacing `encKey` with `export_key` would make the slot key depend on the server's OPRF seed. That is the only change that stops a database thief or a proxy from testing guesses against the slot. It was rejected for two reasons. First, it removes **offline unlock**: the key could only be recomputed with the server online, so the local slot copy would no longer open the vault when the server is down or unreachable, a feature that exists today. Second, it gives the server the **power to deny vault access**: a server that refuses OPRF evaluation, or a deployment that loses its seed, locks people out of files that exist only on their own computers, and the server cannot do that today. The cost also includes dual slots during migration and a relaxed "exactly one PASSWORD slot" rule. The account secret in section 7 reaches the same goal without those costs.

## 5. Interim A: how much would be thrown away

A fixes replay for observers and proxies months earlier (it needs no native build, no new library, no external review beyond the transcript and state machine), and it leaves the chain alone. Accounting:

| Part | Survives into C? |
|---|---|
| DPoP session binding, `InstallKeyStore` seam, `install_id` writes | Yes, all of it |
| `auth_scheme` states, `upgrade_pending`, admin list, v1 off switch, scheme pins | Yes |
| `auth_exchanges` table (generalized to hold OPAQUE server state) | Yes |
| `AuthService` refactor (shared tail: MFA gate, session issue, uniform failure, one commit) | Yes |
| Re-authentication framework (a proof object instead of `currentAuthKey` on every sensitive endpoint) | Yes, the field names and checks stay, only the proof type changes |
| Replay negative-test harness and the Python cross-check scaffolding | Yes |
| Docs and the `/v2` negotiation | Yes |
| HKDF label `etvg-sign-v2`, signing and verifying the login transcript on both sides, `users.sig_public_key` and its key-id column, the challenge and login request bodies | **Thrown away** when an account moves to OPAQUE (the Ed25519 code stays for DPoP) |

Estimate (not measured): about a quarter to a third of the login-specific code and about a tenth of the total effort. An account on A moves to C by the same `upgrade_pending` pattern, with no slot work.

## 6. Step 3: session token replay (kept separate from the login choice)

### 6.1 Design: DPoP structure, per request

Follow [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449). Each authenticated request carries `DPoP: <proof>` and `Authorization: DPoP <token>`.

- Proof: a JWS of type `dpop+jwt`, `alg` `EdDSA` (Ed25519, RFC 8037), the public key as `jwk` in the header, claims `jti`, `htm`, `htu`, `iat`, `ath` (base64url SHA-256 of the access token), and `nonce` when the server supplied one.
- **Token binding:** the key's RFC 7638 thumbprint is written to `sessions.install_id` at session creation. Because every proof carries the `jwk`, the server verifies with that key and compares its thumbprint to `install_id`. No new key column is needed.
- **Server nonce (RFC 9449 section 8 and 9):** stateless nonce `base64url(timestamp || HMAC(nonceKey, timestamp))`, accepted for 5 minutes, returned in a `DPoP-Nonce` header on every response, and demanded with `401` and `WWW-Authenticate: DPoP error="use_dpop_nonce"` when missing or stale. A proof cannot be generated far in advance. `nonceKey` is a new `ServerSecrets` subkey.
- Replay: `iat` within plus or minus 60 s, and `(thumbprint, jti)` kept in a bounded in-memory set until `iat` plus 120 s. After a server restart the set is empty, so a captured proof can be replayed against the same request for at most 60 s. State this in the docs.
- `htu` is compared with a configured public origin (`vault.security.public-origin`), never the `Host` header, because the tunnel may rewrite it. Query and fragment are ignored as in RFC 9449 section 4.3.
- A bound token is refused under the `Bearer` scheme.

### 6.2 Deviations from RFC 9449, and why

1. **Body integrity.** DPoP does not sign the body. Require RFC 9530 `Content-Digest: sha-256=:...:` on every request with a body and add the same digest to the proof as an extension claim `cdg`. Chosen over RFC 9421 HTTP Message Signatures because 9421 needs a structured-field parser and signature-base construction, which is a larger and more error-prone parser than a JWT with fixed claims. The server rejects a request whose body hash does not match both the header and the claim.
2. **Server-held key.** RFC 9449 binds the token at an authorization server. Here the login endpoint is the authorization server and also the resource server, so the thumbprint goes into `sessions.install_id` directly instead of a `cnf` claim.
3. **Login binding.** The install key thumbprint is inside the signed login transcript (A) or the AKE context (C), so a proxy cannot strip or swap it. A proxy that strips it makes the signature fail, so the login fails closed.
4. **Token scheme.** Unbound legacy sessions (v1 logins and clients that cannot store a key) keep `Bearer`.

### 6.3 Strict parsing rules (a single `DpopProofParser`, tested hard)

Accept only `alg` `EdDSA` with `crv` `Ed25519`. Reject `none`, every `HS*`, `RS*`, `PS*`, `ES*`. Reject `typ` other than `dpop+jwt`. Reject `crit`, `kid`, `x5c`, `x5u`, `jku`, `jwk` containing `d` or any private member, `jwk` with extra members. Exactly three segments, no padding, header at most 512 bytes, whole proof at most 1 KiB. Strict JSON: reject duplicate keys (`STRICT_DUPLICATE_DETECTION`), reject trailing data, require every claim present and of the right type, reject unknown claims. Compare `htm` case-sensitively. Check every claim, not just the signature. Signature verification uses the JDK `Signature` Ed25519 with RFC 8032 strictness (non-canonical `s` refused).

### 6.4 Where the key lives, and the fallback

- Interface `InstallKeyStore` (client `vault-core`, no JavaFX): `load()`, `create()`, `sign(bytes)`, `thumbprint()`. First implementation `FileInstallKeyStore`: a 32 byte Ed25519 seed in an owner-only file in the app data folder (same permission handling as `KdfPins` and the slot cache). The protocol sees only the thumbprint and signatures, so the planned Tentackle keyring spike can replace the store without any protocol change. Flatpak apps can normally write their own data folder, so the file store should rarely fail there.
- What the file key protects against: a stolen token (logs, proxy, server memory, network). It does not protect against malware running as the user or a copy of the user's files, and the token still needs the password-derived login.
- **Strict by default:**
  - A session obtained with a v2 login that is not bound is refused for admin roles and for sensitive actions (slot changes, password change, username change, email change, second-factor changes, switch user, user and access administration, system settings): `403 binding_required` (new error code).
  - Server setting `vault.security.session-binding.allow-unbound` (default `true` only while v1 is on, documented to be set to `false` in production once rollout is done). When `false`, no unbound session is issued at all.
  - Escape hatch: `vault.security.session-binding.allow-unbound-sensitive` (default `false`) for a deployment that must let a key-less machine change its own password.
  - Legacy v1 sessions are "legacy sessions" and are governed by the v1 switch, not by these rules. They end when v1 is turned off.
- The same binding applies to the MFA token, the passkey poll token and the switch-user session: the install key is stored with the MFA challenge at step 1 and the second step needs a proof.

### 6.5 What this does and does not stop

Stops: use of a stolen token without the key, replay of a captured request, tampering with method, path or body.
Does not stop: a proxy that reads all traffic (the API is not end-to-end encrypted, but vault contents and slots are, so it mostly reads ciphertext and account metadata), a proxy dropping or delaying requests, malware on the user's machine, a hostile server (it holds the token anyway).

### 6.6 Bonus when C lands
The OPAQUE session key lets the server return the session token encrypted to the client, so a proxy that merely relays the login cannot read it. Bind the install key thumbprint into the AKE context. DPoP stays for the requests that follow.

## 7. Evaluation: a user-held account secret

Goal: close the offline guessing path through the slot (and the login verifier) for a database thief or a proxy, without the export_key chain.

**Design sketch (this is a proposal, not a specified protocol).**
- At account creation the client generates a 128 bit random secret `K` (shown as grouped base32 with a check digit), shows it once in a "recovery kit" (print or save), and stores it per device in the OS keyring (the Tentackle keyring spike) or an owner-only file where no keyring exists.
- The slot KEK becomes `HKDF(ikm = encKey, salt = K, info "etvg-kek-password-v2")` (or an HKDF over both). This is the roadmap's `kdfFlags` bit 0 ("a device secret is mixed into the KEK") used with a portable secret instead of a per-device one. The slot is re-wrapped by the same transaction as a password change (existing endpoint, `expectedRevision`).
- Optionally `K` also feeds the login derivation (A: the signing seed; C: the OPAQUE password input is `password` and a value derived from `K`). Then the public key or the OPAQUE record is also unguessable offline. Cost: a login on a new device needs `K`.
- Effect: an attacker with the database, the slots, the public key and a proxy's whole capture still has to guess a 128 bit value, whatever the password strength. Offline guessing through the slot becomes infeasible. I did not find a flaw in this reasoning, but I did not prove it (**UNVERIFIED**; the standard references to read are 1Password's published "two-secret key derivation" white paper, whose exact mixing step I am recalling from memory and have not verified).

**Enrollment of a new device.** Password plus `K`. `K` arrives by typing it (with the check digit), scanning a QR code from the recovery kit, or a QR code shown by an enrolled device. A device-to-device transfer must itself be encrypted and authenticated (a short-lived PAKE or a code compared on both screens); that transfer protocol is **not designed here** and would need its own review.

**Loss of all devices.** Password plus the recovery kit recovers everything. Without the kit, the vault key cannot be recovered by anyone, including the server, because the server never holds `K`. Files live only on the user's computers, so this is permanent loss of the files, as a forgotten password already is today until the recovery key exists. If `K` also feeds the login derivation, the account cannot be signed into either, and "account recovery" needs an administrator reset that creates a new vault key (the old files are gone). The project has no password reset yet (roadmap).

**What "recovery" means.** There are three different things: (1) recover the password (reset by email, not built), (2) recover access to the vault key (a recovery slot or the kit), (3) recover an account. The account secret does not provide (1). It makes (2) depend on the kit. A **recovery slot** (roadmap item 1, a random 256 bit key kept by the user, wrapping the same vault key) is the same idea implemented as a second slot, not mixed into the password KEK. It must exist before the account secret is switched on, or a lost `K` is fatal.

**How it relates to the planned device-secret slot (roadmap item 2).** The planned device secret lives on one computer, so a vault with it cannot be opened on a second computer unless the secret is copied. The account secret is the same mechanism made portable and user-held. The two should not be built as separate features. Recommend one design: a single secret, stored per device in the keyring and also held in the recovery kit, flagged in `kdfFlags` bit 0, opt-in, introduced after the recovery slot.

**Claims I could not verify:** that the Tentackle keyring works on Windows, macOS and Linux inside Flatpak (the dependency is declared and "no code uses these yet"); that a portal secret service is reachable from the Flatpak build; the exact security argument for the HKDF mixing step; user acceptance of typing a 26 character secret on every new device.

**Recommended position:** ship login v2 first, then the recovery slot, then the opt-in account secret (before OPAQUE if the order is a choice, because it closes the larger remaining gap). Until then every document must say that a database-only thief can guess a vault account's password offline against its slot.

## 8. The plan

Release order: **server first** at every step. A step lists goal, files, schema, tests, rollback.
Proposed versions (your call): server 3.2.0 and client 12.1 for interim A and session binding, server 4.0 and client 13.0 for OPAQUE.

### Step 0. Write `docs/LOGIN_V2_PLAN.md`
Copy this file. No other change. Rollback: delete it.

### Phase I: interim A and session binding

**I1. Server schema V10.**
- Goal: room for scheme state, keys, exchanges.
- Files (server): `src/main/resources/db/migration/V10__login_v2.sql`, `UserRow`, `UserRepository`, `AccountRepository`.
- Schema: `users.auth_scheme ENUM('V1','V2_PENDING','V2') NOT NULL DEFAULT 'V1'`; `users.sig_public_key BINARY(32) NULL`; `users.sig_key_id SMALLINT NULL` (reserved, null means stored in the clear); `users.auth_hash` made `NULL`able; `users.v2_upgraded_at DATETIME(3) NULL`; new `auth_exchanges(challenge_hash BINARY(32) PK, purpose ENUM('LOGIN','REAUTH','UPGRADE'), username_hash BINARY(32), user_id UUID NULL, state VARBINARY(512) NULL, created_at, expires_at, consumed_at NULL)` with an expiry index; index on `sessions.install_id`; extend `login_attempts.outcome` with `BAD_CHALLENGE`.
- Tests: `MigrationIT` upgrade from V9 with existing rows (every account `V1`, nothing else changes).
- Rollback: Flyway forward-only, so V10 only adds nullable columns and a table. Code before V10 ignores them.

**I2. Server primitives and the transcript.**
- Files: new classes in `auth` (`LoginTranscript`, `Ed25519Verifier` using JDK `Signature`), no new dependency.
- Transcript: label `etvg-login-v2`, then fields each with a 4 byte big endian length (same encoding as `CRYPTO.md` section 3): protocol version, scheme, server id (configured, `vault.security.server-id`), canonical username, challenge (32 bytes), public key, install key thumbprint (empty if unbound), kdf salt, kdf params.
- Tests: RFC 8032 vectors, transcript golden bytes, field-by-field mutation (each changed field must fail).

**I3. Server challenge and v2 login.**
- Files: `AuthControllerV2`, `AuthService` (extract the shared tail used by v1 and v2: lockout check, one commit per failure, MFA gate, `SessionIssuer.issue`), `LoginChallengeService`, `RateLimiters` (challenge counted with prelogin, login with login).
- Endpoints: `POST /v2/auth/begin`, `POST /v2/auth/login`. Challenge: 32 random bytes, stored as SHA-256, 60 s life, bound to the username hash, consumed by one `UPDATE ... WHERE consumed_at IS NULL AND expires_at > now` before the signature check, so a failed attempt burns it. Unknown, disabled, pending, locked and passkey-only accounts get the same uniform `401 invalid_credentials` and the same work (one signature verification against a real or dummy key).
- Tests (replay negatives): the same login message twice (second fails), an expired challenge, a challenge issued for another username, a challenge used after a failed attempt, a wrong protocol version, a wrong scheme, a wrong server id, an install key thumbprint changed in flight, a challenge replayed across `LOGIN` and `REAUTH`, concurrent double submit (exactly one wins), purge of expired rows; the existing uniform-failure, rate-limit, lockout and MFA tests rerun against v2.
- Rollback: disable by `vault.security.login-v2.enabled=false` (default true after release); v1 untouched.

**I4. Server re-authentication proof.**
- Files: `Reauthenticator`, DTOs (`ChangePasswordRequest`, the second-factor and email requests, `SwitchUserRequest`, vault slot replace): accept `currentAuthKey` for V1 accounts or `reauth {challengeId, signature}` for V2 accounts. New `POST /v2/auth/reauth/begin`.
- Tests: each sensitive endpoint with a V2 proof, a replayed proof, a proof for another purpose, a proof from a session of another account; a wrong proof counts as a failed login (same counter).

**I5. Server upgrade and scheme state machine.**
- Files: `UpgradeService`, `AdminService` (list of accounts still on V1, `GET /v1/admin/users` gains `authScheme`), settings `vault.security.v1-login.enabled` (default true), `docs/DEPLOY.md`.
- Behaviour: `POST /v2/auth/upgrade {currentAuthKey, publicKey, proofOfPossession}` (session required, V1 re-authentication, signature over `etvg-register-v2 || username || publicKey`) sets `V2_PENDING`. The first successful v2 login sets `V2`, clears `auth_hash`, and v1 then answers the uniform `401`. With `v1-login.enabled=false`, v1 login is refused for everyone and the administrator list shows who was left.
- Tests: pending account still logs in with v1; first v2 login flips state; v1 refused afterwards (uniform failure, same timing class); state cannot go backward; a stolen v1 session cannot register a key without `currentAuthKey`; admin list; the switch.
- Rollback: set the scheme back to `V1` by a one-line CLI command (new `reset-login-scheme --username`), which also needs `auth_hash` to exist, so **do not clear `auth_hash` until a configurable grace period after the first v2 login** (default 0, recommended 14 days). Decide this in your answers (open decision 3).

**I6. Server session binding.**
- Files: `sessionBinding` package (`DpopProofParser`, `DpopFilter` running after `RequestSizeFilter`, `NonceService`, `ProofReplayCache`), `AuthService.authenticateSession` and `authenticateForSecuritySetup` (compare thumbprint, refuse `Bearer` on a bound session, apply the strict policy), `SessionIssuer.issue`, `AdminService` line 649, `SessionRepository.insert` (write `install_id`), `ErrorBody` codes `binding_required`, `use_dpop_nonce`.
- Settings as in 6.4. New config `vault.security.public-origin`.
- Tests: every parser rule in 6.3, replayed `jti`, wrong `htm`, wrong `htu`, stale `iat`, missing or stale nonce, wrong `ath`, body hash mismatch, proof from another key, `Bearer` with a bound token, unbound session on an admin endpoint and on each sensitive endpoint, `allow-unbound=false`, restart window documented by a test with a cleared cache.

**I7. Client vault-core.**
- Files: `net.englandtechnologies.crypto.login`: `SignKeyDerivation` (HKDF label), `LoginTranscript`, `InstallKeyStore`, `FileInstallKeyStore`, `DpopProof` builder using Tink `Ed25519Sign.KeyPair.newKeyPairFromSeed` (present in Tink 1.20.0, checked with `javap`) and `Ed25519Verify`.
- Tests: RFC 8032 vectors, transcript golden bytes equal to the server's, proofs verified by the server parser's rules, the key file is owner-only and survives restart, a damaged key file is replaced only with an explicit warning.
- Cross-check: `vault-core/src/test/python/verify_login_v2.py` with Python `cryptography` (Ed25519, HKDF) and `argon2-cffi`: derive from the contract vectors, build the same transcript, and compare the public key and the signature byte for byte (Ed25519 is deterministic, so signatures must be identical). Another script parses a Java-made DPoP proof with a strict JWT library to prove an independent parser accepts it, and feeds it malformed variants. Server tests also verify the same signature with JDK, BouncyCastle (already a server dependency) and RFC 8032 vectors. Three implementations (Tink, JDK, BouncyCastle) plus Python.

**I8. Client vault-app.**
- Files: `api/ApiClient` (central request builder: attach `DPoP` and `Content-Digest`, handle `DPoP-Nonce` retry), `api/LoginService` (begin, scheme choice, v1 fallback only when no pin), `api/UpgradeService` (after a completed v1 login), `api/KdfPins` neighbours (scheme pin), `PasswordService`, `SecurityService`, `VaultApi`, `AdminApi`, `SwitchUserService`, `AccountService`.
- Behaviour: never send a v1 `authKey` to an account pinned as v2; never fall back from a bound session to `Bearer`; if the response says `bound:false` after the client offered a key, warn and stop.
- Tests: extend `LoginFlowTest`, `ApiClientTest` against the stub server (password never in a request, the pin blocks downgrade, nonce retry works, key store failure goes unbound and is shown to the user), `KdfDowngradeFlowTest` still passes.

**I9. Docs and rollout.**
- Files: `docs/API.md` (both repos, kept identical apart from the header sentence): new section for `/v2` and DPoP, updated 3.3 text; `docs/THREAT_MODEL.md`; `docs/CRYPTO.md` (new label); `docs/OPAQUE.md` (correct the database-only claim, point to this plan); `ROADMAP.md`; server `docs/DEPLOY.md`.
- Rollout order: server 3.2.0 with v1 on and `allow-unbound=true`; client 12.1; watch the admin list; flip `allow-unbound=false` in production; later flip `v1-login.enabled=false`. No fixed cutoff date.
- Manual checklist: back up the database before the migration, run `migrate`, check `/v1/health`, sign in with an old client (v1) and with the new one, confirm the admin list, confirm `install_id` is written for a new session, confirm `cloudflared` still passes the `DPoP` and `DPoP-Nonce` headers and the `Content-Digest` header unchanged (a header allow-list in the tunnel config would break binding; I could not check the tunnel configuration).

### Phase R: the gate for OPAQUE (nothing here changes production code)

**R1. Audit delta review.** Obtain `v0.5.0..v4.0.1` as a diff, list the dependency tree (`cargo tree`), run `cargo audit` and `cargo vet`, and decide who reviews the delta (a paid reviewer or a documented self-review you accept). Output: a written decision in `docs/OPAQUE.md`. Rollback: none, it is analysis.

**R2. Spikes, time-boxed, in a scratch repo.** Pass criteria written in advance.
- S1 build `opaque-ke` plus wrapper to `wasm32` with no WASI and a host `etvg_fill_random`; run the RFC 9807 vectors through it. Pass: all vectors match.
- S2 run it in Chicory (interpreter and build-time compiler) from Java 25 inside Gradle. Pass: a client login operation under 1 s with Argon2id as a host import, no reflection or agent at runtime.
- S3 host import Argon2id through `argon2-jvm`, with a client profile table. Pass: same output as the crate's Argon2id for the same parameters (cross-check) and no parameter comes from the server.
- S4 instance per operation, memory zeroing, secrets never in a log. Pass: a heap inspection shows no password bytes after the operation (best effort, JVM limits stated).
- S5 fallback: route 1 as a Linux-only server build through the foreign function API. Pass or fail recorded.
If S1 to S3 fail, switch to route 1 and re-estimate.

**R3. RFC vectors and interop.** RFC 9807 test vectors on both sides. A second independent implementation (candidates: Go `bytemare/opaque`, a Python implementation; **UNVERIFIED**: availability, conformance and audit status of each) performs a full registration and login against our wrapper. Pass: interop in both directions.

**R4. Decision record.** Cipher suite (ristretto255 or P-256, since the JDK has no ristretto255, which only matters to a pure Java option), the client Argon2id profile and its floor, how `ServerSetup` and the OPRF seed are stored (a new `ServerSecrets` subkey, or remote seed in a sidecar), written into `docs/OPAQUE.md`.

### Phase C: OPAQUE
**C1.** Wrapper crate repo, pinned toolchain, vendored dependencies, reproducible build, the `.wasm` hash constant (route 2) or the per-OS build, signing and updater changes (route 1).
**C2.** Server: `ServerSetup` storage, `/v2/auth/opaque/*` through the negotiation (`scheme: "opaque"`), `auth_exchanges.state` holds the server login state, schema adds `users.opaque_record VARBINARY(...)`, `opaque_version`. Same uniform failure and rate-limit tests plus replay negatives (same KE3 twice, stale state, state for another user, wrong version).
**C3.** Client: `OpaqueClient` behind the same `LoginService` seam, profile table with a floor, scheme pin, `AccountService` registration through OPAQUE, `PasswordService` re-registration in the same transaction as the slot, DPoP thumbprint in the AKE context.
**C4.** Migration from V1 or from A using `upgrade_pending`. The OPAQUE record is registered at a completed login (A or v1), the first successful OPAQUE login clears the old verifier. No slot work (chain unchanged).
**C5.** Retire A's login signing (keep Ed25519 for DPoP) once no account is on it.
Rollback for each: the scheme field per account and the server switches; the previous verifier is kept until the first success plus the grace period.

## 9. Recommendation

1. Login: build interim A now (Ed25519 challenge-response, public key in the clear, vault chain unchanged, no new library), and gate OPAQUE through opaque-ke behind a delta review and the spikes.
2. OPAQUE route: Wasm in Chicory with Argon2id and entropy as host imports, native foreign-function build as the fallback.
3. Session: DPoP structure per request with the install key, `Content-Digest` body integrity, server nonce, strict parser and strict default-deny fallback.
4. Migration: `upgrade_pending`, v1 refused only after the first v2 login, admin list, a switch, no cutoff date.
5. Close the slot guessing path later with the recovery slot and then an opt-in user-held account secret. Do not use the export_key chain.

## 10. Residual risks (plain language)

- A TLS-terminating proxy still reads all API traffic and can drop or delay requests. The tunnel is in production today.
- Until the account secret (section 7) exists, a database thief or a proxy that saw a slot can guess a vault account's password offline. Strong passwords are the only defence. No login protocol fixes this with the chain unchanged.
- The public key in the clear is a second guessing verifier (visible to a proxy at registration, upgrade and password change).
- First contact with a server has no pin, so a hostile server can pick any KDF settings at or above the floor and can claim an account is still on v1.
- The install key file protects against a stolen token, not against malware or a copy of the user's files. A machine that cannot store a key runs unbound, and sensitive actions are refused there by default.
- After a server restart a captured proof can be replayed for at most 60 s against the identical request.
- v1 stays exposed for every account that has not upgraded, and for dormant accounts indefinitely, because there is no cutoff date.
- `opaque-ke` 4.x has no audit that I could find; the 2021 audit covers a draft-03 version.
- Chicory's maturity, performance and the Wasm build chain are unmeasured.
- The cloudflared configuration was not inspected; it must not strip or rewrite the new headers.

## 11. What an independent review should look at

1. The login transcript and the challenge lifecycle (atomic single use, the burn on failure, uniform timing and failure, the unknown-user path).
2. The upgrade state machine (`V1`, `V2_PENDING`, `V2`), including every way to bypass it and every way to be locked out.
3. The DPoP parser and policy (section 6.3, the strict fallback, the nonce, the replay cache, `htu` handling behind the tunnel).
4. The re-authentication proof on every sensitive endpoint, and `PUT /v1/vault/slots`.
5. For OPAQUE: the wrapper crate, the delta from v0.5.0 to the chosen release, the dependency tree, the Wasm build and Chicory (or the native build, signing and updater), the host imports, the entropy path.
6. The docs: no claim of database-only protection for vault accounts.

## 12a. Final decisions and execution rules (from you, supersede anything above)

Scope: Phase I (I1 to I9) only. Phase R and Phase C (OPAQUE), the account secret and the recovery slot are out of scope.

- Grace period before the v1 hash is cleared after the first successful v2 login: 14 days, cleared by the existing `CleanupTask`. Until then v1 is refused for upgraded accounts but `auth_hash` stays for rollback. (This fixes open decision 3 and the I5 rollback note.)
- Versions: server 3.2.0, client 12.1.
- Server id in the transcript: the configured string `vault.security.server-id`. The client compares it with the hostname of its own configured `server.url`; a mismatch fails the login closed. Never derived from request headers. (Fixes open decision 6.)
- The public key is stored in the clear. The nullable key-id column stays. No document may claim database-only protection for vault accounts.
- Added tests: a fuzz or property test for `DpopProofParser` and for the transcript decoder, and a test that duplicate JSON keys are rejected.
- Work order: I1 to I9, server first at every step, on a local feature branch in each repo, one local commit per step with a clear message. Never push. Run each step's tests (`./gradlew test`, plus the Docker integration tests on the server) before moving on. Never weaken or delete an existing test.
- Gates, each with a report (files changed, tests added, deviations and why) and a wait for your go-ahead: after I3 (server v2 login end to end, every replay negative passing), after I6 (server session binding), before I9 (docs and rollout).
- If the code contradicts the plan: stop and ask.
- Constraints: v1 login unchanged until you turn it off; uniform-failure, rate-limit, lockout, MFA and passkey tests keep passing; no new crypto library (JDK, Tink, BouncyCastle only); strict DPoP parsing per 6.3; never log passwords, authKey, signatures, tokens, challenges or private keys; no migrations against any real database (you back up and run `migrate`); do not touch cloudflared, `ServerSecrets` values or production config; no GUI control, manual steps as a checklist; no em dashes; CamelCase packages; edit in place and show whole files or whole methods in reports.
- Final report: per step what was done and the test result; the `verify_login_v2.py` results; your manual rollout checklist; every UNVERIFIED claim now verified or still open.

## 12. Open decisions

1. Chicory's release status and fit with Gradle (spike R2), and whether you accept it as a dependency if the project is renamed under the Bytecode Alliance.
2. Who performs and pays for the `opaque-ke` delta review (R1).
3. Grace period before the v1 hash is cleared after the first v2 login (recommend 14 days, so a bug in the v2 client can be rolled back without locking anyone out).
4. Whether the account secret (section 7) comes before OPAQUE in the schedule, and whether it also feeds the login derivation.
5. Version numbers for the two releases.
6. Whether the server id for the transcript is a configured string or the hostname of the configured URL, given the tunnel.

## 13. Verification of this plan (when executed)

- Server: `./gradlew test` (unit), integration tests with Docker (`AuthIT`, new `LoginV2IT`, `SessionBindingIT`, `MigrationIT`).
- Client: `./gradlew test`, then the Python cross-checks (`python3 -m pip install cryptography argon2-cffi` once).
- Manual checklist (nothing here is done by me): back up and migrate the database; sign in with an old and a new client; confirm the admin list of v1 accounts; confirm `install_id` is set; confirm the tunnel passes the new headers; flip `allow-unbound` in a staging copy first; record the restart replay window test.
