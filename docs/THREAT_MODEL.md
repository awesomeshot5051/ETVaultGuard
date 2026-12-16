# Threat model

What ETVaultGuard protects, against whom, and what it cannot do. Written to be read by someone deciding whether to trust it.
The cryptography itself is in [CRYPTO.md](CRYPTO.md) and the protocol in [API.md](API.md).

## The design in one paragraph

Everything that matters is derived and checked **on the client**. The password never leaves the computer. The client derives two
keys from it with Argon2id: one is sent to the server to prove who you are (and is hashed again there), the other opens your
vault and never leaves. Files are encrypted on this computer and stay on this computer. The server is **untrusted for
confidentiality**: it stores accounts, hashes, permissions and the wrapped vault key, and nothing it holds can decrypt a file.

## Who is assumed to attack

| Attacker | What they can do | What stops them |
|---|---|---|
| Someone on the network | Read or change traffic | HTTPS with certificate checking; redirects never followed |
| A thief of the server's database | Try passwords offline against the stored hashes, public keys and wrapped keys | Argon2id on the client (cost 3 passes, 64 MiB by default). **Not prevented**: for an account with a vault the key slot is a verifier that costs the same per guess as the login key, so database-only theft always allows offline guessing. Only a strong password limits it |
| Someone who recorded a login | Send it again (old login) | The v2 login signs a fresh challenge; the old login still has this problem for every account that has not moved |
| Someone who stole a session token | Use the session | A session tied to the install key needs a proof from that key on every request (section "The v2 login and session binding") |
| A malicious or hijacked server | Answer anything: weak settings, old data, other people's data, nothing | See "What a hostile server can and cannot do" below |
| A person with this computer, unlocked | Everything the signed-in user can do | Out of scope. The vault locks after five minutes and on sign-out, and the key is wiped from memory |
| A person with this computer's files, locked | Copy files, edit the program's small local files | Files are encrypted; local files are not secret (and are not trusted either) |
| A modified client | Skip any check the client makes | See "What the server cannot enforce" |

## What a hostile server can and cannot do

**Cannot:** read a file, a file name, a folder name or the vault key. Make a slot from another account open (the account id is bound
into every wrapping). Make the vault accept data that was changed (every layer authenticates itself).

**Can, and what the program does about it:**

- **Ask for weak password protection.** A server can answer "prelogin" with a cheap Argon2id setting. If the client used it, the
  key it sends would be cheap to guess offline, with no login needed. The same would apply to the key wrapping a new vault key and
  to a new password. **Protection:** before deriving anything the client refuses settings below a floor that is part of the client
  (3 passes and 64 MiB, configurable only in the client's own `config.properties`), refuses an unknown parameter-set version,
  and refuses settings weaker than this computer last saw for the account, unless the person explicitly accepts. A refusal
  happens before anything is derived, so nothing is sent. **Limit:** the first time an account is seen there is nothing to
  compare with, so the floor is the only protection; a server that is hostile from the first contact can pick any setting at or
  above the floor. The pins are a plain file, so they protect against the server, not against someone who can edit files here.
- **Return older vault key data.** A server can replay an older set of slots. An old slot only opens with the old password, so
  this does not leak a key, but it can confuse and, for someone who knows the old password, restore access. **Protection:** the
  client keeps the highest revision it has seen and refuses a lower one, or different data under the same revision, with an
  explanation and a way out if the server really was restored. **Limit:** a computer that has never seen the vault has nothing to
  compare with, and the saved copy is a plain file.
- **Withhold or delete the key data.** Then the vault cannot be unlocked on a new computer. A computer that already has a saved
  copy still opens it (offline unlock). A recovery key (if the person made one) opens the vault from the same slots.
- **Refuse service, or log who connects and when.** Nothing in the design hides that.

## The v2 login and session binding (client 12.1, server 3.2.0)

What changed, and what did not:

- **Replay of a login is fixed for accounts on v2.** The client signs a single-use challenge together with the server's name, the
  account, the salt and cost and the install key's thumbprint. A recorded login is useless, and so is one made against another server.
  The old login (`/v1/auth/login`) is unchanged and still replayable for every account that has not moved to v2, until the operator turns
  it off. There is no cutoff date.
- **A stolen session token needs the install key.** A bound session is refused under `Bearer`, and every request needs a fresh proof from
  that key, bound to the method, the address, the token and the body. **The install key is kept in the system keyring when there is one
  (Linux libsecret has been run; Windows and macOS have not), otherwise in an unencrypted file** (CRYPTO.md section 11.5); the Security
  window says which. Whoever can read the file has the binding. The keyring keeps it out of backups and copies of the user's files, but
  **it does not protect against malware running as the user**, which can ask the keyring for it, and the key is not hardware-backed or
  non-exportable.
- **A proxy that terminates TLS (the Cloudflare tunnel) still reads every request and response**, and can drop or delay them. Binding
  stops it reusing what it saw, not reading it. It also sees the public key at registration, upgrade and password change.
- **The database is still a guessing target.** The stored public key and, for a vault account, the key slot let a thief of the database
  test passwords offline. Nothing in v2 changes that, and no document says otherwise. A user-held account secret (LOGIN_V2_PLAN.md,
  section 7) would, and is not built.
- **Replay memory is per process.** After a server restart a captured request can be replayed for up to a minute. The limiter that
  skips proofs from an address with 30 refused proofs a minute is also per process, and a shared address (a household, an office) shares
  one allowance.
- **Upgrade window.** An account moved to v2 is `V2_PENDING` until its first v2 sign-in; during it the old login still works. The
  client signs in with v2 right after the upgrade; if that fails the window stays open until the next sign-in. After the first v2
  sign-in the old hash is kept for 14 days for rollback and then cleared; a password change clears it at once and ends the rollback.
  A hostile server can claim an account is still on the old login the first time a computer sees it; after that the client refuses.
- **Passkey-only accounts are upgraded from the passkey session, with the password typed once.** They never use the password login that
  triggers the automatic upgrade, so after a passkey sign-in the client asks the server which scheme the account is on and, for `V1`,
  asks for the password (and an authenticator code if the account has one), at most three tries. "Not now" is allowed: the account then stays
  on the old login, and **with `v1-login.enabled=false` it can no longer do any sensitive action** (no auth key is accepted), so upgrade
  such accounts before turning the old login off. The account stays `V2_PENDING` until its first right v2 proof of the password (the next
  sensitive action), because it can never make a v2 sign-in; until then its old hash is kept and the rollback window has not started.
  A second computer learns the scheme from the server's answer, and a hostile server can still claim `V1` the first time a computer sees
  an account (the usual limit); it can never lower what the computer already knows.
- **Sign-in with a passkey alone** can be started by anyone. The approver types a code shown only in the starting app, and is told when
  and from which coarse network it was requested, and which account it is for. A person who is talked into typing the attacker's code
  and confirming still gives the attacker a session, **bound to the attacker's key**. The server cannot see that the person did not
  start it.
- **Clock.** Proofs are valid for a minute either side; a computer whose clock is further off cannot sign in and is told to check it.
- **Not yet verified in production:** that Cloudflare passes `DPoP`, `Content-Digest`, `Authorization: DPoP` and `Date` unchanged (only
  `DPoP-Nonce` is confirmed so far), and that it does not rewrite the request path. The key-file permission code for Windows and macOS
  has never been run.
- **A damaged `scheme-pins.json` fails closed** (no old login for any account until the person resets it). **So does a damaged
  `kdf-pins.json`**: sign-in and password changes are refused for every account until the person resets it, because the alternative is to
  forget every pin and compare a server's settings with the fixed floor alone. "Damaged" includes a file that is empty, cut short, of
  another shape, or has one impossible number. The damaged file is never overwritten by anything but that reset. A reset (or deleting
  the file) starts every account at the floor again, so it is the same state as a new computer: until each account signs in again, a
  server could offer weaker settings than before without the client noticing, as long as they are above the floor. Both files are plain
  files: someone who can edit files on the computer can still edit a pin down, and the program cannot tell a deleted file from a new
  computer.

## What the server cannot enforce

The server never sees a password, so it **cannot check one**. That has consequences that are inherent to this design:

- **The password policy is advisory.** A modified client can register an account with any password, and a malicious server can
  serve a weaker policy. The program's own client keeps a floor whatever the server says: at least 12 characters, and it refuses
  well-known and obviously patterned passwords (a common word with a few digits, a repeated chunk, a run of keyboard keys). That
  helps honest users and is not a guarantee. The strength meter is only length times the size of the character pool, so it
  over-rates predictable passwords; the blocklist covers the worst of that.
- **What actually limits a weak password:** the cost of each guess (Argon2id, protected by the floor and the pins), the lockout and
  rate limits on the server, and two-step verification (authenticator app or passkey), which an administrator can require.
- Password expiry is the one rule the server enforces itself, because it only needs the date.

## The vault on this computer

- Names, folders and sizes are in one encrypted index; on disk there are only containers with random names. What the disk still
  shows: roughly how many files, each container's size and times, and when the vault last changed.
- Someone who can **write** to the vault folder can put back an older valid index or container, and it will open (rollback). The
  format cannot detect that. Details in [CRYPTO.md](CRYPTO.md), "Known limits".
- A file opened in another program exists decrypted on disk for as long as it is open there. Wiping it afterwards is best effort and
  unreliable on SSDs and modern file systems. The built-in editor and the picture viewer never write plaintext to disk.
- Hidden data (steganography) hides, it does not protect.
- The files live on this computer only. Losing the disk loses them. A forgotten password loses them too, unless a recovery key was made
  while the vault was open. The recovery key opens the vault only; it does not reset the account's password. **It is a second way in:**
  anyone with the key and the slots (a copy of the database or the saved slots file) has the vault key, whatever the password. A key
  saved as a file next to the vault protects against a forgotten password but not against someone who takes the computer.

## Planned, in order

1. ~~A recovery key, as one more key slot~~ (built, see CRYPTO.md section 4.1). Still missing: a way to reset a forgotten password.
2. An opt-in device secret mixed into the key that wraps the vault key, so a stolen server database cannot be attacked offline
   without it. It needs the recovery key first.
3. A user-held account secret mixed into the vault key slot, which is what would make database-only guessing infeasible (it needs the
   recovery slot first).
4. A new authentication protocol based on OPAQUE (see [OPAQUE.md](OPAQUE.md)), targeted at the 13.0 release. It would remove the
   server's say over the stretching cost altogether. It does **not**, with the vault key chain unchanged, stop guessing against the slot.

## Reporting

See [SECURITY.md](../SECURITY.md).
