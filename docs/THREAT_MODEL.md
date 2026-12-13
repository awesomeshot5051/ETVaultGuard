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
| A thief of the server's database | Try passwords offline against the stored hashes and wrapped keys | Argon2id on the client (cost 3 passes, 64 MiB by default) and again on the server; the wrapped key needs the password |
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
  copy still opens it (offline unlock). There is no recovery key yet.
- **Refuse service, or log who connects and when.** Nothing in the design hides that.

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
- The files live on this computer only. Losing the disk loses them, and a forgotten password loses them too, until the planned
  recovery key exists.

## Planned, in order

1. A recovery key, as one more key slot (the format already has room for it).
2. An opt-in device secret mixed into the key that wraps the vault key, so a stolen server database cannot be attacked offline
   without it. It needs the recovery key first.
3. A new authentication protocol based on OPAQUE (see [OPAQUE.md](OPAQUE.md)), targeted at the 13.0 release. It would remove the
   server's say over the stretching cost altogether and keep anything guessable off the server.

## Reporting

See [SECURITY.md](../SECURITY.md).
