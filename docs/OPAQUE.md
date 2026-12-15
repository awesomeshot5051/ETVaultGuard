# OPAQUE for a future authentication protocol (targeted at 13.0)

**Status: a design note. Nothing here is built, and nothing should be built until the gate at the end is met.**

**Update (client 12.1, server 3.2.0).** The interim v2 login (an Ed25519 signature over a challenge, `/v2/auth/...`, API.md section 12)
now removes the replayable login credential, so the urgency that motivated this note is gone. OPAQUE stays a candidate for 13.0. Two
claims below were wrong or incomplete and are corrected here:

- **"An attacker with the database alone cannot test guesses at all" is false for an account with a vault.** The vault key slot is
  `AES-GCM` under a key derived from the same Argon2id output as the login key, so it is itself an offline password verifier, and the
  server's OPRF seed does not protect it. OPAQUE protects the login verifier only. The one change that would protect the slot is making
  the slot key depend on the OPRF seed (the `export_key` chain), which was **rejected** (below), or mixing in a secret the user holds.
- **"The audited implementation".** The NCC Group audit (2021) covered `opaque-ke` 0.5.0, an implementation of draft 03. Version 4.0
  (October 2025) follows RFC 9807 and was rewritten in part; no audit of the 4.x line was found. The gate below applies to the version
  that would be shipped, not to the one that was audited.

**Why the `export_key` chain was rejected.** Replacing `encKey` with `export_key` would make the slot key depend on the server's OPRF
seed. That removes **offline unlock** (the key could only be recomputed with the server online, so the local slot copy would stop
opening the vault when the server is down) and gives the server the **power to deny access** to files that exist only on the person's
own computers (a server that refuses an OPRF evaluation, or loses its seed, locks people out). The vault chain therefore stays as it is.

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
anything that works as a password-equivalent, and an attacker with the database alone cannot test guesses against the *login record*,
because every guess needs the server's own secret OPRF seed (not against a vault key slot, see the update above). Retrofitting that into v1 would mean different request bodies, a different number of
round trips, and different server state, all behind the same URL, with old and new clients meeting the same endpoint. So it must be a
**new protocol version**, `/v2/auth/opaque/...`, negotiated and served alongside v1.

## What OPAQUE would give this program

- **No password-equivalent on the server**, and no offline guessing of the login record from the database alone (the OPRF seed lives in
  the server's secret configuration, not the database; the program already keeps such a secret in `ServerSecrets`).
- **A stretching profile owned by the client.** In OPAQUE the key-stretching function (Argon2id here) runs on the client over the OPRF
  output. Its parameters belong to the client's configuration, identified by a version, and are not an answer from the server. That
  closes the downgrade problem at its root instead of detecting it.
- **An `export_key`**: a key only the client gets from registration and login. It could take the place of `encKey` as the input to the
  slot key. **It will not**: see "Why the `export_key` chain was rejected" above. The chain stays `password -> Argon2id -> encKey -> slot KEK -> vault key -> file keys`.
- **A session key** from the key exchange, to bind the session that is issued.

What does not change: the vault format, file containers, the folder index, key slots (apart from one more slot version), two-step
verification, passkeys, permissions, and the opaque bearer token a session uses.

## How the existing pieces map

| Today | With OPAQUE |
|---|---|
| `POST /v1/auth/prelogin` returns salt and cost | not needed: the client's profile is fixed by its version |
| `authKey` sent on login | an OPRF round and a key exchange; the server never sees a derivable key |
| `encKey` from the same Argon2id output | unchanged (the `export_key` chain was rejected) |
| slot KEK = HKDF(`encKey`, `etvg-kek-password-v1`) | unchanged |
| password change: new salt, new `authKey`, new slot in one request | new OPAQUE registration record and the existing slot rewrap in one request |
| login result: session or MFA challenge | unchanged shape |

## Migration

- A per-account `auth_scheme` on the server (`V1`, `V2_PENDING`, `V2` exist today; an OPAQUE state would be added next to them). A server serves both until it is told to stop serving v1.
- **Upgrade at a login the client already completed.** The client has the password at that moment, so it registers an OPAQUE record
  (the same `upgrade_pending` pattern API.md section 12.5 uses for the v2 login). No slot work is needed, because the chain is unchanged.
- A client that only knows v1 keeps working for accounts still on v1. An upgraded account cannot be used with a v1-only client, which
  is why this is a major release (13.0) and why the server release that serves v2 comes first.
- A later server setting switches v1 off for upgraded accounts, and finally for all.
- Passkey-only accounts have no password and are not affected.

## What has to be true before any code

The state of libraries was checked in December 2026 and is the reason this is a note and not a patch:

- RFC 9807 is an IRTF (CFRG) Informational RFC, not an IETF standard.
- The implementation that was audited is the Rust `opaque-ke` 0.5.0 (NCC Group, 2021, draft 03); the current 4.x line follows RFC 9807 and no audit of it was found. It has no Java binding. Java 25's foreign function API could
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
