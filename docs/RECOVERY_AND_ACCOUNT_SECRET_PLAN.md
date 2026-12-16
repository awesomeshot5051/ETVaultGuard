# Plan: password recovery first, then the account secret

Status: **a design, decided on 2026-12-16 (see "Decisions" at the end). Part 1 step 1 is built (the repair of the password slot from the
recovery key); everything else is not.** It follows the recovery key (built, client 12.1) and the install key in the system keyring (built,
client 12.1). Where I checked something in the code I say so; where I am recalling or arguing, I say that too.

## 0. Where things stand

- **The recovery key opens the vault only.** It does not give back the account. A person who forgets the password and has no passkey
  cannot sign in at all; a person with a passkey signs in but cannot do any sensitive action (every one asks for the password again).
- **Nothing resets a password.** `ROADMAP.md` lists "password reset by email" as open. What exists to build on (checked in the server code):
  a verified email address and a mailed six digit code (`EmailService`: 30 minutes, 5 tries, one per minute), the single use challenges in
  `auth_exchanges` (`ExchangePurpose`), `UserRepository.changeCredentialsV2` (replaces salt, cost and public key and clears the old
  hash), `SessionRepository.revokeAllExcept`, the `reset-mfa` command, and the vault slots endpoint, which already keeps a recovery slot
  across a password change.
- **The vault key is the hard part.** A password reset that cannot re-wrap the vault key leaves a new password that opens nothing. The only
  thing that can unwrap it without the old password is the recovery key. So recovery of the account and recovery of the vault are one design.

## Part 1. Password recovery

### 1.1 Goals and non-goals

- A person who forgot the password gets back into the account with a new password, and keeps the vault if they have the recovery key.
- The server never sees the password, the recovery key or the vault key, and the reset does not give it a new way to read anything.
- **Not a goal:** opening the vault without the recovery key. That is impossible by design. The reset offers "start a new vault" instead, with
  a loud warning, and keeps a local copy of the old key slots (1.5) in case the recovery key turns up later.
- **Not a goal:** protecting an account whose email and second factor are both in an attacker's hands.

### 1.2 What a person must prove

Two entry points, one finishing step.

- **From the sign-in screen, signed out ("Forgot password?").** Needs a verified email address. The proof is a code mailed to it, typed into
  the app (never a link, so there is nothing to phish). If the account has a second factor (authenticator app, passkey, or an account
  recovery code) one of them is **also** required. This is a second proof, not an alternative to the email.
- **From a signed-in session** (the passkey case, and the author's own). The proof is a fresh second factor in that session: a passkey
  assertion or an authenticator code. No email is needed, so an account with no mail set up can still use it.
- **No second factor and no passkey session:** the email code alone, but the reset only completes after a delay (24 hours, setting
  `reset-delay`), and a notice goes to the address when it starts and when it completes. **Any successful sign-in with the current password
  cancels a pending reset** (the owner proves they still have the password), and a notice says so. Decision A.

Every path ends in the same place: a short lived, single use **reset token** (256 random bits, only its hash stored, 10 minutes, scoped to
one account) that the finishing step spends.

### 1.3 Server

New in the server (target 3.3.0):

- `POST /v2/auth/reset/begin` `{"username"}`. Public. **Always the same answer**, whether or not the account exists, has an email, or can
  reset. If it can, a code is mailed (best effort, after the answer is built, so timing does not tell). Limits: per address, per account
  (1 a minute, 5 an hour), and global, so it cannot be used to flood someone's inbox.
- `POST /v2/auth/reset/verify` `{"username","code","factor"}` returns `{resetToken, eligibleAt}`. A wrong code, an expired one and an
  unknown account all give the same `401 invalid_credentials`. Five wrong tries burn the code. **Wrong codes are counted against the code,
  not the account**, so someone guessing cannot lock the real owner out of signing in.
- `POST /v2/auth/reset/from-session` (session plus a fresh passkey assertion or authenticator code) returns the same token, no email.
- `GET /v2/auth/reset/slots` (reset token) returns the account's key slots and revision, so the client can open the recovery slot.
- `POST /v2/auth/reset/complete`:
  - Body: reset token, new salt, the server's default cost, the new public key, a signature over a transcript that holds a reset
    challenge and the install key thumbprint (new `Purpose.RESET`, label `etvg-reset-v2`, so a login or registration signature is never
    accepted here), and **either** a new `PASSWORD` slot with `expectedRevision` **or** `"discardVault": true`.
  - One transaction: `changeCredentialsV2` (this also moves a v1 account to v2), replace only the `PASSWORD` slot (or delete all slots for
    `discardVault`), revoke **every** session, clear lockout and failure counters, write an audit row, then mail "your password was reset".
  - Passkeys, the authenticator app and account recovery codes are left alone. The reset token is spent even if the request fails after
    verification, so it cannot be tried twice.
- Schema V13: a `password_resets` table (user, code hash, tries, created, eligible at, expires, consumed). The reset token reuses
  `auth_exchanges` with a new `RESET` purpose.
- The public endpoints are classified like sign-in in `EndpointClassificationIT` and carry the same binding rules.
- `reset-password --username=NAME` command (decision E), which works like `create-user`: the operator types a temporary password on the host,
  the key is derived there, the credentials are replaced (the account becomes v2, the old hash is gone), `must_change_password` is set so
  the next sign-in forces a change, **every session is revoked**, an audit row is written, and **the vault slots are never touched**.
  Needed because the SuperAdmin cannot be reset by anyone else, and because a person without a verified email has no other way.

### 1.4 Client

- **Repair the password slot with the recovery key (BUILT, step 1; no server change).** After the vault is opened with the recovery key, the
  window offers to wrap the same vault key for the account's current password and replace the `PASSWORD` slot (`VaultService.repairPasswordSlot`).
  Before anything is sent, the old slots are copied to `slots-before-repair-<time>.json` next to the saved copy and the copy is read back and
  compared (`VaultCache.backUpSlots`); if that fails nothing is changed. The server's password proof means a mistyped password is refused. A
  slot this version cannot read is never replaced. Every other slot, above all the recovery slot, is carried unchanged.
- **Change the password with the recovery key (BUILT, step 1b, needed by decision E).** Found while reading `PasswordService`: the normal password
  change re-wraps the old password slot, and when that slot does not open with the current password (which is exactly the state after an
  operator reset) the change fails as "wrong password". So the forced change at the next sign-in would be blocked. Step 1b lets the
  person give the recovery key in that case, so the vault key comes from the recovery slot and is wrapped for the new password in the same
  request. Without a recovery key the change is refused with a clear message, never done by discarding the slot.
- **"Forgot password?" on the sign-in screen.** Steps: user name; mailed code; second factor if the account has one; recovery key (or
  "I don't have it"); new password (the normal policy check); done.
  With the recovery key: unwrap the vault key from the recovery slot, derive the new keys with a fresh salt and the server's defaults
  (through `KdfGuard.checkNewPassword`), build and open-check the new password slot, sign the reset transcript, send `complete`, then sign in
  with the new password.
  Without it: a warning that every file in the vault becomes unreadable for good, a typed confirmation, `discardVault`.
- **From a signed-in session** the same dialog starts at the second factor step.
- Password and recovery key arrays are wiped as everywhere else; neither is ever sent.

### 1.5 What happens to the old key slots when a vault is discarded

Decision B: an email-only reset may discard the vault only with a second factor or after the delay, **and only after the old key slots are
copied locally and the copy is verified**. The client uses `VaultCache.backUpSlots` (built in step 1: a dated owner-only file, read back and
compared, removed if it does not match) and sends `discardVault` only after it returns. If the recovery key is found later, the old files can
still be opened from that copy. Without the copy a discard is permanent, so without it there is no discard.

### 1.6 What each attacker gets

- **Only the mailbox, account has a passkey or authenticator app:** nothing. The second factor is required as well.
- **Only the mailbox, no second factor:** after the delay (and unless the owner notices the mail and cancels) the account. **Not the vault**:
  the slots do not open without the password or recovery key. They can discard the vault, which is why the old slots are copied locally and
  why open decision A recommends a passkey for every account that has files.
- **Mailbox and a second factor:** the account, not the vault.
- **A thief of the database:** nothing. There is no reset secret stored except hashes of short lived codes.
- **A malicious or compromised server:** can already deny service or impersonate the account. The reset adds that it can swap the public
  key. It cannot make a forged recovery slot open (the slot is authenticated) and cannot make the client accept an older revision
  (the saved revision check applies).
- **Someone spamming `begin`:** limited per address, account and globally; at worst the owner gets a few mails.

### 1.7 Build order and gates

1. **Done.** Repair the password slot from the recovery key (client only). Tests: nothing to repair, wrong password, conflict, locked vault,
   a slot that cannot be read, another key generation, a copy that cannot be made, the v2 proof, nothing secret sent; mutation checks.
1b. **Done.** Change the password with the recovery key when the current password does not open the slot (client only; see 1.4). Tests: the
   key is used only when needed, the old slots are copied first, a typing mistake or wrong key changes nothing, the v2 proof; mutation checks.
2. Server `begin` and `verify` with a stub mail sender (**tests never read the real mail key file**), the uniform answers, limits.
3. Server `complete`, slots, revoke, audit, mail, V13. Integration tests for each rule above, including: a v1 account becomes v2; a token
   works once; a login signature is refused as a reset signature; an old session stops working; `discardVault` deletes only what it should.
4. Client dialog and service, against the stub server first; the Python script rebuilds the reset transcript independently.
5. The signed-in path, then the `reset-password` command.
6. Docs: API, DEPLOY (new settings, mail needed for the signed-out path), THREAT_MODEL, CRYPTO, TESTING, CHANGELOG, ROADMAP.
7. **Gate before Part 2:** a manual end-to-end reset against your real server, with the checklist, with a recovery key and without one.

### 1.8 Server jar

Part 1 needs a new server jar and the V13 migration, run before the jar starts (as for V12). Client 12.2 would work with older servers only for
step 1 of the build order (the repair), not for the reset.

## Part 2. The account secret

### 2.1 What it closes, and what it does not

Today a thief of the database can test passwords offline against two things: the public key (it is derived from the password alone) and the
vault slot. A 128 bit secret `K`, held by the person and never sent, mixed into **both**, makes that infeasible whatever the password is.
It does **not** help against malware on a computer that holds `K`, against someone who has `K` and the password, or against a weak
Argon2 cost; it does not make the server blind to who signs in.

### 2.2 Design

- `K` is 128 random bits shown as Crockford base32 (26 characters plus a 4 character check, like the recovery key) in groups of four.
- **One mixing point.** After Argon2id: `master' = HKDF-SHA256(ikm = master, salt = K, info = "etvg-master-k1", 32 bytes)`. The existing
  `authKey`, `encKey` and `signSeed` are then derived from `master'` with their present info strings. So the slot KEK, the login key and
  every proof depend on `K`, with nothing mixed in anywhere else.
- **Argument (mine, not reviewed):** `HKDF-Extract` is `HMAC(salt, ikm)`. With a uniformly random 128 bit secret as the HMAC key, the
  output is a pseudorandom function of `master` that an attacker without `K` cannot evaluate, so he cannot test a password guess. I have
  not found a flaw and have not proved it. Decision D: no named reviewer is required, because the project is open source and others can
  read it; the document and the code say plainly that this argument is the author's and unreviewed.
- **Alternative I have not checked:** Argon2 has a built in "secret" input meant for exactly this. Whether the Java binding in use exposes it
  is unknown to me. HKDF is the portable choice.
- **No protocol change.** The server sees a public key and a slot like any other. `LoginTranscript` already holds salt and cost and needs no
  new field. The `PASSWORD` slot gets `kdfFlags` bit 0 (`FLAG_ACCOUNT_SECRET`, which `KeySlot` already reserves under another name), which
  is bound into the slot's AAD, so a slot cannot be read as if `K` were not needed.
- **The recovery slot does not depend on `K` or the password.** That is what makes `K` safe to lose (2.5).
- **Turning it on** is the existing v2 password change request with the **same** password: new public key from the `K` mixed derivation, new
  `PASSWORD` slot, recovery slot untouched, one transaction. **No new endpoint.** Turning it off and rotating `K` are the same request.
- **Where `K` lives on a device:** the system keyring (the same `KeyringAccess` as the install key), with "ask every time" as the other
  choice. A plain file fallback is not offered silently.
- **Telling a new device it is needed (decision C):** no server flag. A flag in the pre-login answer would have to be faked for unknown names
  or it reveals which accounts exist. Instead, after the **first failed v2 sign-in on a computer that holds no local secret** for the
  account, the sign-in screen offers an optional account secret field, with **one retry only**, and says plainly that the failed attempt
  counts against the account (it is counted by the server like any wrong password).

### 2.3 Rules that prevent a lock out

- Refused unless a recovery slot exists **and** the person has typed back the first and last groups of `K` and of the recovery key.
- The setup dialog says in plain words that without `K` a new computer cannot sign in, and that the way back is the recovery key plus the
  password reset of Part 1.
- **Lost `K`, password known, recovery key kept:** open the vault with the recovery key, reset the account (Part 1) to new credentials
  with or without a new `K`. Nothing is lost.
- **Lost `K` and no recovery key:** the vault is gone. This is the cost of the feature and the reason it is opt-in and last.
- A computer that holds `K` in the keyring keeps working; the keyring entry is checked for being readable before the change is sent.

### 2.4 Build order and gates

1. `AccountSecret` type with the text form and check, like `RecoveryKey`; the derivation in `vault-core`; Python vectors that recompute
   `master'`, the sign seed, the encryption key and the slot KEK independently; mutation checks (drop `K` from each derivation in turn).
2. `KeyWrapper` and `KeySlot` handle the flag; refuse a flagged slot without `K`; tests for every wrong combination.
3. Client service: enable, rotate, disable, change password with `K`, sign in with `K`, unlock with `K`; flows against the stub server.
4. Dialogs, then the new-computer prompt.
5. Docs and the threat model: what `K` changes and, in the same place, what it does not.
6. **Gate:** manual end-to-end on the real server, including the recovery path in 2.3, before anyone is told to rely on it.

### 2.5 Not designed here

Moving `K` between computers (a typed value only, in the first version). QR transfer needs its own encrypted, authenticated protocol and its
own review. A hardware-backed key (TPM, Secure Enclave) was judged not worth the work.

## Part 3. Cross-cutting

- **Versions:** server 3.3.0 (V13, reset endpoints), client 12.2. Server first, always.
- **Unverified until you run them:** every new dialog, the mail path against the real provider, the reset on the real server behind
  Cloudflare (new public endpoints need the same header checks as sign-in), and anything on Windows or macOS.
- **Rollback:** V13 only goes forward. The new endpoints can be switched off by the `reset` setting (404). A reset that already happened
  cannot be undone, which is the point of the notice mails.
- **Mail:** the signed-out path needs `email.enabled` and a verified address on the account. Without them only the signed-in path and the
  operator command work. I will not read the mail key file (your standing rule).

## Decisions (made on 2026-12-16)

- **A. Accounts with no second factor:** may reset by email alone, with the 24 hour delay and notice mails, and **any successful sign-in with
  the current password cancels a pending reset.**
- **B. `discardVault`:** an email-only reset may discard the vault only with a second factor or after the delay, and only after the old key
  slots are copied locally and the copy is verified, before the server slot is replaced.
- **C. New-device prompt for `K`:** no server flag. After the first failed v2 sign-in on a computer with no local secret, offer an optional
  account secret field with one retry only, and tell the person that the failure counts.
- **D. Review of the `K` mixing:** no named reviewer. The project is open source and others can read it; the author builds it.
- **E. Delay and the operator command:** the delay is 24 hours. The `reset-password` command works like `create-user` (a temporary password
  typed on the host), forces a change at the next sign-in, revokes every session, writes an audit row and never touches the vault slots.
