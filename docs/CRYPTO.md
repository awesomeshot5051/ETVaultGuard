# Cryptography

How the vault protects files. The code is in `vault-core`, package `net.englandtechnologies.crypto.vault`. It has no
JavaFX, HTTP or session code, so what a reviewer must read stays small. The password-to-key step is described in
[docs/API.md](API.md) section 3.1 and is not repeated here.

**Status.** Implemented and tested: the core (sections 1 to 6), the server's slot endpoints ([API.md](API.md) section 11, API
server 3.1.0), the client's unlock, local copy and the explorer-style vault with its encrypted folder index (sections 7 and 8).
Not built: the recovery slot, the device secret, backups to a location the person chooses, and server-side sync.

## 1. Goals and what is trusted

- Files are encrypted on this computer and **stay on this computer**, in a local vault folder or a place the user chooses.
- The server stores only the **key slots** that hold the vault key. It never receives file contents, names or file keys.
- The server is untrusted for confidentiality. Nothing it stores or returns can be used to read a file without the password.
- The password never leaves the client. The server learns `authKey`, which cannot be turned back into `encKey` (they come from
  the same Argon2id output by two different HKDF labels).

## 2. Key hierarchy

| Key | How it is made | Where it lives |
|---|---|---|
| `master` | Argon2id over the NFKC-normalized password, the account's 16 byte salt and the server's cost | memory, wiped at once |
| `authKey` | HKDF-SHA256 of `master`, info `etvg-auth-v1` | sent to the server (hashed again there) |
| `encKey` | HKDF-SHA256 of `master`, info `etvg-enc-v1` | memory, wiped after the slot is opened or made |
| slot KEK | HKDF-SHA256 of `encKey`, empty salt, info `etvg-kek-password-v1`, 32 bytes | memory, wiped |
| vault key (VK) | 32 random bytes, `SecureRandom` | wrapped in key slots; plaintext in memory only while unlocked |
| data key (DEK) | 32 random bytes per file | wrapped under the VK in the file header |
| content key | derived by the streaming AEAD from the DEK and a random salt, per file | never stored |
| metadata key | HKDF-SHA256 of the DEK, empty salt, info `etvg-meta-v1`, 32 bytes | never stored |
| index key | HKDF-SHA256 of the VK, empty salt, info `etvg-index-v1`, 32 bytes | never stored |

Why a vault key between the password and the files: a password change wraps the same VK under the new password and no file is
touched. A recovery key or a device secret becomes one more slot holding the same VK.

Primitives (Tink 1.20.0): AES-256-GCM with a random 96 bit nonce (`AesGcmJce`) for wrapping and metadata; AES-256-GCM-HKDF
streaming (`AesGcmHkdfStreaming`, HMAC-SHA256, 1 MiB segments) for content; HKDF-SHA256 (`Hkdf`).

## 3. Associated data

Every AEAD call binds what it protects to its context. Associated data is a purpose label followed by fields, **each with a 4
byte big endian length in front**, so different field lists never produce the same bytes. `uuid` is 16 bytes (most significant
half first) and `int` is 4 bytes big endian.

| Use | Label | Fields |
|---|---|---|
| Slot wrapping | `etvg-slot-v1` | user id (uuid), slot id (uuid), slot type code (int), slot version (int), `kdfFlags` (int), vault key version (int) |
| File data key | `etvg-dek-v1` | user id (uuid), file id (uuid), vault key version (int) |
| File metadata | `etvg-meta-v1` | file id (uuid) |
| File content | `etvg-content-v1` | file id (uuid), file format version (int, 1) |
| Folder index | `etvg-index-v1` | user id (uuid), vault key version (int), index revision (long, 8 bytes) |

Effects: a slot moved to another account, relabelled, or given other flags does not open. A wrapped data key moved onto another
file or key version does not open. The content AAD deliberately holds nothing that changes when a data key is re-wrapped, so a
vault key rotation never has to re-encrypt a body. A body moved onto another file's header fails, because every file has its own
data key.

## 4. Key slots

A slot is `slotId`, `type`, `slotVersion`, `kdfFlags`, `vaultKeyVersion` and `wrapped`.

- `wrapped` is `nonce (12) || ciphertext (32) || tag (16)`, 60 bytes: AES-256-GCM of the VK under the slot KEK with the slot
  AAD above.
- `type`: `PASSWORD` (1), `RECOVERY` (2), `DEVICE` (3). Only `PASSWORD` can be opened by this version.
- `kdfFlags` bit 0 is reserved for "a device secret is mixed into the KEK". This version refuses any slot with a non-zero flag, an
  unknown type, or a slot version other than 1, with a clear "needs a newer version" error. Nothing is guessed.
- Password change: open the old slot, wrap the same VK for the new password (new slot id), open the new slot once as a check, and
  send it with the new password key in one request ([API.md](API.md) section 11.3).

## 5. File container

The `.etvg` format. Numbers are big endian.

```
"ETVG" | formatVersion (1 byte, =1) | fileId (16) | vaultKeyVersion (4)
       | wrappedDek length (4) | wrappedDek | encMetadata length (4) | encMetadata
       | streaming ciphertext
```

- `wrappedDek` is AES-256-GCM of the DEK under the VK (`nonce || ciphertext || tag`, 60 bytes).
- `encMetadata` is AES-256-GCM of the encoded metadata under the metadata key.
- Metadata encoding: a version byte (1), name, relative path and MIME type each as a 4 byte length and UTF-8 bytes, then the
  size and the modified time as 8 byte numbers. **Limits:** name 1024 bytes, path 32768 bytes, MIME type 256 bytes. Every length is
  checked against its limit before any buffer is made, and the header's two length fields are checked against fixed maximums
  (256 bytes for the wrapped key, 34105 for the metadata). A hostile file cannot make the reader reserve a large buffer.
- Content: the streaming AEAD with the DEK as key material and the content AAD above. Its stream starts with a header (1 length
  byte, a 32 byte salt, a 7 byte nonce prefix). The key is HKDF-SHA256 of the DEK with that salt and the AAD. Each 1 MiB segment is
  AES-GCM with the nonce `prefix || segment number (4) || last-segment flag (1)`. Truncation, reordering and edits fail.
- The header can be stored apart from the body. `FileCrypto.rewrapDek` changes only the header.

## 6. Handling plaintext

- **Decrypt to a file only with `FileCrypto.decryptToFile`.** A segment is verified before it is released, but earlier segments
  have already been written when a later one fails. The helper decrypts into a scratch file, and the result reaches the target
  only if everything verified. On any failure nothing is left at the target (an existing file stays) and the scratch file is
  overwritten with zeros and deleted.
- **The built-in editor and the picture viewer never write plaintext to disk.** They read the file into memory
  (`FileCrypto.decryptToBytes`, with a size limit checked while reading, 10 MiB for text and 50 MiB for pictures) and encrypt the
  result back from memory.
- **A file opened in another program needs a decrypted copy**, because that program works on a file. It lives in
  `<app data>/scratch/<account id>/<random id>/<real name>` (or `vault.scratch-dir`), the folder is private to the user where
  the file system supports it, and the copy is overwritten once and deleted when the session ends (section 8.4). The scratch
  folder is on the primary drive by default, because the app data folder is in the home folder.
- The scratch file is plaintext. If it is on another file system than its target, the verified file is copied beside the target
  and then renamed over it, so the target is replaced atomically either way.
- Wiping is best effort. Overwriting does not reliably erase data on SSDs or on journaling or copy-on-write file systems, and
  not at all for copies in backups or cloud folders. One pass is used because more passes add nothing on modern drives.
  Full-disk encryption is the real protection for plaintext that was ever written.
- Keys are `byte[]` and are wiped after use. A Java `String` copy of the password cannot be wiped (see
  `ClientKeyDerivation`).

## 7. Unlocking and the local cache

- Login does not keep `encKey`. A separate **unlock** step asks for the password, derives `encKey`, opens a slot and keeps the VK
  in memory only. This also works for accounts that sign in with a passkey and have no password step at login.
- First use creates the VK and a `PASSWORD` slot and uploads it (revision 0, [API.md](API.md) section 11.2). It is refused while
  `mustChangePassword` is set, so the vault key is never protected by a password someone else chose.
- **Offline unlock.** The client keeps a local copy of the account's slots **and the salt and cost parameters from prelogin**,
  because without them the password cannot be turned into `encKey` without the server. None of that is secret. The copy
  (`<app data>/users/<account id>/slots.json`, owner-only permissions, with a `username.txt` hint beside it that is never read
  back) is refreshed at every successful unlock, and used only when the server cannot be reached (connection failure or a 5xx
  answer). After a password change it is refreshed, or dropped if that fails, because a stale copy would only open with the old
  password.
- **What the server says is checked before it is used.** Before a key is derived, the settings the server returns must be at or above
  the client's floor (3 passes, 64 MiB), of a known version, and not weaker than this computer last saw for the account (pinned in
  `kdf-pins.json`, per server and account, updated only after something proved the settings were real). A refusal happens before
  anything is derived, so nothing is sent. The vault key data is compared with the copy saved here: a lower revision, or different
  data under the same revision, is refused. See [THREAT_MODEL.md](THREAT_MODEL.md). Not done on purpose: putting the settings into the
  slot's associated data (Argon2's output already depends on every setting, so a wrong one cannot open the slot) and a MAC over the
  saved copy (its key would be the vault key, known only after unlocking, and an older valid copy would still verify). A tamper-resistant
  counter belongs with the keyring and device-secret phase.
- **Wrong passwords** are slowed down locally: the first two cost nothing, then the wait doubles from 2 seconds to a minute.
  The attempt is checked on this computer (the wrapped key either opens or not), so the server never sees it. This only stops
  quick guessing at an unlocked session; someone with the cache file can still guess offline at the cost of one Argon2id run.
- The vault key is wiped on lock, logout, session end, switching user, closing the window, five minutes without activity, and
  program exit. Locking always runs in the same order: files open in other programs get a final save, the store is closed, then
  the key is wiped. It is never written to disk and never sent anywhere.

## 8. The vault on disk: a hidden tree

Everything the person sees (names, folders, sizes, dates) lives in **one encrypted index**. On disk there are only containers
with random names, so someone with the disk cannot see the shape of the folder tree or any name.

```
<app data>/users/<account id>/vault/        (or the folder the person chose)
    index.etvi            the encrypted tree (index.etvi.bak is the generation before)
    data/ab/<uuid>.etvg   one container per file, in a folder named by the first two characters of its id
    vault.lock            held while the vault is open
```

### 8.1 The index file

```
"ETVI" | version (1 byte, =1) | revision (8) | nonce (12) || AES-256-GCM ciphertext || tag (16)
```

- The key is HKDF-SHA256 of the VK with info `etvg-index-v1`. The associated data is in section 3, so an index cannot be moved to
  another account or key generation, and the revision in the clear cannot be changed without the tag failing.
- The plaintext is `count (4)` followed by the entries, then zero padding up to a multiple of 4 KiB, so the exact number of entries
  is not visible.
- An entry is: id (16), kind (1: file, 2: folder), parent id (16, all zeros for the top level), content id (16, the container of a
  file, zeros for a folder), size (8), modified time (8), time it was put in the trash (8, 0 if not), name (length 4, UTF-8,
  1 to 1024 bytes), MIME type (length 4, UTF-8, 0 to 256 bytes).
- **Limits are checked before anything is allocated:** at most 250,000 entries, an index file of at most 192 MiB, every length
  against its limit, entry ids unique, padding all zeros. Any violation is `MALFORMED`. Names are limited to 255 bytes in the
  vault itself and may not contain a slash, a backslash, a control character, or be "." or "..".
- Putting an item in the trash only stamps the time; its place in the tree is kept, so Restore needs nothing else.
- A fixed sample is in `vault-core/src/test/resources/format-vectors.properties` and is opened by both the Java tests and
  `verify_vectors.py`.

### 8.2 Order of writes and recovery

The program writes in an order where a crash or a full disk never loses a file:

- **Add:** write the container to a temporary file and rename it into place, then save the index.
- **Edit:** write a new container, point the entry at it, save the index, then delete the old container.
- **Delete forever:** save the index, then delete the container.
- **Move, rename, trash, restore:** one index write.
- The index is written to a temporary file and flushed, the current one is copied to `index.etvi.bak`, and the new one is renamed
  into place, so there is always a complete index on disk.

When the vault opens: temporary files from an interrupted write are removed; containers lying loose in the vault folder (the
12.0 layout) are moved into `data/`; the index is read (the backup copy if the index is damaged); then the folder is compared
with the index using a directory listing only. A container the index does not know is **adopted** into a top-level folder named
`Recovered`, under the folder and name stored in its own header. An entry whose container is gone is shown with a warning
instead of being hidden. An index with a name that is not allowed, a parent that does not exist or loops, or two items with one
name is repaired in memory and saved. If both index copies are unreadable the vault says so and changes nothing; the person may
then rebuild, which sets the damaged files aside (never deletes them) and adopts every container into `Recovered`.

A container can be checked against the entry that points at it: its header names its own id, and a container swapped or renamed
into another entry's place is refused rather than read as that file.

One writer at a time: `vault.lock` is held while the vault is open, and a second window or program gets a clear message.

### 8.3 Encrypting and decrypting folders

Encrypting a folder creates a real folder in the vault with the same structure, empty folders included, and encrypts each file
inside it. Links and anything that is not a regular file are skipped and counted, never followed. Adding a folder that is already
there merges into it and gives a new file a number rather than replacing one. Decrypting any mix of files and folders restores
the structure, never overwrites (a number is added), cleans names for the target file system, and refuses a path that would
leave the chosen folder. Each file appears only after it fully verified. Progress is counted in files and bytes against totals
known before the work starts, and a cancel keeps what was already done.

### 8.4 Files open in other programs

A file opened in another program is decrypted into the scratch folder (section 6) and watched. The size, modified time (to the
nanosecond) and identity of the file are looked at twice a second, which also catches programs that save by writing a new file and
renaming it over the old one. When the file has stopped changing for a second it is encrypted back, replacing the content of the
same entry, so nothing is lost if the window is closed first. "Done" saves what is pending and removes the copy; the vault
locking does the same for every open file. If the final save fails the copy is **kept**, never dropped, and the next unlock
offers to save it under `Recovered / Unsaved edits`.

### 8.5 Hidden data (steganography)

A text or a picture in the vault can carry a hidden message, and a picture can carry a hidden file. This hides, it does not
protect: the vault keeps the picture or text encrypted, and the hidden part goes with it, but once the file is decrypted and shared,
anyone who knows to look can read the hidden part. In a picture, the lowest bit of each colour value carries the data, behind a
header with a length and a CRC-32 so a picture with nothing hidden is told apart from one with something. The picture is saved as
PNG, because any lossy format would destroy the data. In a text, the message is written with zero-width characters.

## 9. Known limits

- **Rollback and swapping within a vault's own history.** Each layer authenticates its own data and ties it to the account and the
  file, but nothing ties the layers to each other over time. Whoever can write to the vault folder (or a sync service that stores
  it) can put back an older valid index (an old tree, old names) or an older valid container for the same entry, and it will open.
  The format cannot detect that: the revision is shown, but nothing outside the files remembers it. Fixing it needs a counter kept
  elsewhere.
- **A stale local slot cache.** Offline, the cached slot still opens with the *old* password if the password was changed on
  another computer, until the next sign-in refreshes it. Anyone who has the old password and this computer's files can use that.
  Online, the client refuses a revision lower than the highest it has seen, but a computer that has never seen the vault has nothing
  to compare with, and the saved copy and the pins are plain files that someone with access to them can edit.
- **What the disk shows.** Not names or the folder shape, but the number of files (roughly: the index is padded), each container's
  size and times, and when the vault was last changed.
- **Plaintext while another program has a file open.** The decrypted copy exists for as long as the file is open there, and wiping
  it is best effort (section 6). The built-in editor and the picture viewer do not have this.
- **Windows may keep a file locked** while another program has it open, so the final wipe of a scratch copy can fail; the copy is
  then marked as already saved and removed at the next start.
- **One writer at a time.** A vault folder shared by sync software between computers is not supported.
- **Files live on this computer only.** There is no backup and no sync (backups to a location the person chooses, and an optional
  paid server-side sync, are planned). Losing the disk loses the files.
- **No recovery yet.** A forgotten password means the files cannot be opened. A recovery slot is planned first on the
  [roadmap](../ROADMAP.md).
- **The server can** withhold or delete the slots, or return an old slot (it only opens with the old password). It cannot make a
  slot open for another account.
- **Offline guessing.** Someone who obtains the slots (from the server's database or the local cache) can try passwords offline,
  at the cost of one Argon2id run per guess, the same cost as attacking the login hash. A device secret (planned, opt-in) is what
  raises that.

## 10. Verification

- `./gradlew test` runs the unit tests of both modules: round trips (empty, one byte, segment boundaries, 50 MiB), every kind of
  tampering, swapped headers and bodies, the size limits with random-garbage fuzz tests (file headers, metadata and the index),
  decrypt-to-file cleanup, the folder store (names, move rules, copy, trash, search, crash and recovery paths, a damaged or
  hostile index, multi-item encrypt and decrypt with progress), editing in other programs (in-place and replace-by-rename saves,
  failed final saves, leftovers after a crash), secure deletion, hidden data, and `FormatVectorTest`.
- `FormatVectorTest` opens stored samples of the slot, the file container and the index from
  `vault-core/src/test/resources/format-vectors.properties`. If it fails, the on-disk format changed and existing vaults would
  stop opening. Do not regenerate the samples to make it pass.
- **Independent check.** Stored samples made by the same code only show that the format has not drifted. To show the primitives
  are used correctly, `vault-core/src/test/python/verify_vectors.py` opens the same samples with the Python `cryptography`
  package, using only this document's description (no Java, no Tink). It unwraps the slot, unwraps the data key, decrypts the
  metadata and the content, and opens the index. Run it with `python3 -m pip install cryptography` once and then
  `python3 vault-core/src/test/python/verify_vectors.py`; it prints `OK` when both implementations agree. The file sample is a
  single segment, so the multi-segment layout (first segment shorter by the 40 byte stream header) is covered by the Java tests only.
- The JavaFX windows are checked by looking at them; the logic they call is in the tested classes above.
