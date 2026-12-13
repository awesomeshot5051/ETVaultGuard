# OPAQUE for a future authentication protocol (targeted at 13.0)

**Status: a design note. Nothing here is built, and nothing should be built until the gate at the end is met.**

## Why not change `/v1/auth/login`

Version 1 logs in by sending `authKey`, a key the client derives from the password. The server hashes it again and stores the
hash. That has three properties that OPAQUE exists to remove:

1. **The server holds something that can be guessed offline.** Whoever steals the database can try passwords against the stored
   hashes, paying one Argon2id run per guess.
2. **The server chooses the stretching cost.** It returns the Argon2id settings in "prelogin", and the client has to trust them.
   The client now defends against a downgrade with a floor and pinned settings ([THREAT_MODEL.md](THREAT_MODEL.md)), but that is a
   patch on a protocol whose shape is the problem.
3. **A server that is hostile for one login learns a password-equivalent.** The key it receives is what the next login would send.

OPAQUE (an asymmetric password-authenticated key exchange, RFC 9807, July 2025) changes the shape: the server never receives
anything that works as a password-equivalent, and an attacker with the database alone cannot test guesses at all, because every
guess needs the server's own secret OPRF seed. Retrofitting that into v1 would mean different request bodies, a different number of
round trips, and different server state, all behind the same URL, with old and new clients meeting the same endpoint. So it must be a
**new protocol version**, `/v2/auth/opaque/...`, negotiated and served alongside v1.

## What OPAQUE would give this program

- **No password-equivalent on the server**, and no offline guessing from the database alone (the OPRF seed lives in the server's
  secret configuration, not the database; the program already keeps such a secret in `ServerSecrets`).
- **A stretching profile owned by the client.** In OPAQUE the key-stretching function (Argon2id here) runs on the client over the OPRF
  output. Its parameters belong to the client's configuration, identified by a version, and are not an answer from the server. That
  closes the downgrade problem at its root instead of detecting it.
- **An `export_key`**: a key only the client gets from registration and login. It can take the place of `encKey` as the input to the
  slot key, so the vault chain becomes `password -> OPAQUE -> export_key -> slot KEK -> vault key -> file keys`.
- **A session key** from the key exchange, to bind the session that is issued.

What does not change: the vault format, file containers, the folder index, key slots (apart from one more slot version), two-step
verification, passkeys, permissions, and the opaque bearer token a session uses.

## How the existing pieces map

| Today | With OPAQUE |
|---|---|
| `POST /v1/auth/prelogin` returns salt and cost | not needed: the client's profile is fixed by its version |
| `authKey` sent on login | an OPRF round and a key exchange; the server never sees a derivable key |
| `encKey` from the same Argon2id output | `export_key` |
| slot KEK = HKDF(`encKey`, `etvg-kek-password-v1`) | slot KEK = HKDF(`export_key`, a new label), `slotVersion` 2 |
| password change: new salt, new `authKey`, new slot in one request | new OPAQUE registration record and re-wrapped slot in one request |
| login result: session or MFA challenge | unchanged shape |

## Migration

- A per-account `auth_scheme` on the server (`v1` or `opaque`). A server serves both until it is told to stop serving v1.
- **Upgrade at a login the client already completed with v1.** The client has the password at that moment, so it registers an OPAQUE
  record and re-wraps the vault key under the new slot key in **one transaction**, the way a password change already does (the
  `expectedRevision` and transactional slot swap from API section 11 are reused). If either part fails, nothing changes.
- A client that only knows v1 keeps working for accounts still on v1. An upgraded account cannot be used with a v1-only client, which
  is why this is a major release (13.0) and why the server release that serves v2 comes first.
- A later server setting switches v1 off for upgraded accounts, and finally for all.
- Passkey-only accounts have no password and are not affected.

## What has to be true before any code

The state of libraries was checked in December 2026 and is the reason this is a note and not a patch:

- RFC 9807 is an IRTF (CFRG) Informational RFC, not an IETF standard.
- The audited implementation is the Rust `opaque-ke` (NCC Group audit). It has no Java binding. Java 25's foreign function API could
  call a native build, but that means shipping a native library for every operating system the program supports.
- The only pure Java implementation found, Hofmann Elimination, describes itself as unaudited.
- The JNI binding for `libopaque` targets an older draft of the protocol, and needs native compilation.
- The JDK has P-256 but not ristretto255, so a pure Java suite would most likely be the P-256 one; confirm that against the chosen
  library before assuming it.

**Gate:** start only when there is (1) an audited library, or an independent review of the one chosen, (2) the test vectors from the
RFC passing, (3) a second, independent implementation that agrees on those vectors and on a sample registration record (the way
`verify_vectors.py` already cross-checks the file formats against Python), and (4) a written decision on the cipher suite and the
client's stretching profile. Until then the v1 protections stand: the floor, the pins, the revision check, and the limits written
down in [THREAT_MODEL.md](THREAT_MODEL.md).
