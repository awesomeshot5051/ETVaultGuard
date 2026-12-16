# Changelog

All notable changes to ETVaultGuard, newest first. A version's section is used as the release notes by
`./gradlew publishGithubRelease`.

A release is a *mandatory* update when "Update Required" is in its title or in a heading of its notes. Text under a
heading containing `!IMPORTANT!` is shown to users in the update window.

## [12.1] - 2026-12-16

Works with ETVaultGuard API server 3.2.0 or later (run its `migrate` first, schema version 12). It still signs in to an older server
with the old login. **Install the server first.** Moving a passkey-only account to the new sign-in needs a 3.2.0 server built from the
final 3.2.0 source: an older build never says which login an account is on, so the program offers nothing. The recovery key, the repair
of the vault password and the keyring need no server change.

### !IMPORTANT! What this changes
- **Signing in no longer sends a key that is the same every time.** The program asks the server for a one-time challenge, signs it with a key
  made from your password, and sends the signature. Someone who recorded your sign-in cannot repeat it. Your password still never leaves this
  computer. The first time you sign in to an account that is still on the old login, the program upgrades it for you and signs in again.
  If the account has an authenticator app it asks for one fresh code (up to three tries).
- **Your sessions are tied to this computer.** The program keeps a small key. A stolen session token is useless without it. The key is kept
  in the system keyring when there is one (on Linux, the Secret Service through libsecret), and otherwise in a file
  (`install/install-key.bin` in the program's data folder) that is **not encrypted: anyone who can read your files can copy the binding.**
  The Security window says which of the two is in use. **Even in the keyring, a program running as you can ask for the key.** The Windows and
  macOS keyring code has never been run. If the key is damaged the program tells you, and replaces it only if you agree; sessions tied to
  the old key then stop working.
- **If the program's record of which accounts use the new sign-in is damaged** (`scheme-pins.json`), it refuses the old sign-in for every
  account and asks before resetting the record.
- **If the program's record of how your passwords were protected is damaged** (`kdf-pins.json`), it refuses to sign in or change a password
  until you reset it, and tells you what a reset costs. Before, a damaged file was silently treated as empty. An empty or cut-short
  `scheme-pins.json` or `kdf-pins.json` now counts as damaged too.
- A computer whose clock is more than a minute wrong cannot sign in; the program says to check the clock.

### Added
- **The key that ties your sign-ins to this computer moves into the system keyring** when one is available. An existing key file is moved
  only after the key has been read back from the keyring, and is then removed; if anything fails the file is kept and used, and the
  Security window says where the key is. The first start of this version may ask you to unlock your keyring.
- **Change your password with the recovery key.** If your vault password is different from your account password (for example after an
  operator reset the account password), the Change Password window asks for the recovery key after the old password is refused. The vault key
  is taken from the recovery slot and wrapped for the new password in the same step, so no file changes. A dated copy of the old key slots is
  saved first and nothing is sent if that cannot be done. Without the recovery key such a change is refused, as before.
- **Fix the vault password after using the recovery key.** If you open the vault with the recovery key, the program offers to make your current
  account password open it again (for example after the account password was reset). The same vault key is kept and the recovery key keeps
  working. A dated copy of the old key slots is saved first, and nothing is changed if that copy cannot be made.
- **A recovery key for the vault.** From the vault window ("Recovery Key..."), after typing your password, the program makes a key that opens
  your vault if you forget the password. It is shown once, and you type its last group back to prove you have a copy. At unlock, "Use Recovery
  Key..." opens the vault with it. A new key makes the old one stop working. **It opens the vault only: it does not reset your account
  password.** Anyone who has the key and your key slots can open the vault, so keep it separate from this computer.
- **Accounts that sign in with a passkey alone can move to the new sign-in.** After the passkey sign-in the program asks for the password once
  (and an authenticator code if the account has one; three tries at most; "Not Now" is allowed). Before, such accounts were never upgraded.
  A second computer also learns from the server that the account is already on the new sign-in. Needs server 3.2.0 or later.
- **The window opens in the middle of the primary screen.** On Linux that is the screen your desktop settings mark as primary (the program
  asks `xrandr`; where that is not available it uses the screen JavaFX calls primary). The dashboard grows around the middle of the window
  and is widened when its content, such as the welcome message, would be cut off.
- Creating an account (yourself, or as an administrator) uses the new sign-in from the start; the old registration is used only for a server
  that does not have it.
- Signing in with a passkey alone now shows a code that you type in the browser, and the browser page says when and from which network the
  request was made and which account it is for, and asks you to confirm.
- Permission sets and permissions are named in the request body, so a set called "Read only" works while your session is tied to this computer.

## [12.0] - 2026-12-13

Works with ETVaultGuard API server 3.1.0 or later (run its `migrate` first, schema version 9).

### !IMPORTANT! Read this before you use the vault
- **There is no way to recover a forgotten password.** The vault key is protected by your password and nobody else has it,
  not even the server. If you forget the password, the files in your vault cannot be opened. A recovery key is planned.
- **The files live on this computer only.** The server stores nothing but the wrapped key. If the disk is lost, so are the
  files, so keep your own backups.
- **The program now refuses weak password-protection settings from a server.** It will not sign in, set up the vault, or change a
  password if the server asks for fewer than 3 passes or less than 64 MiB of memory, or for settings weaker than this computer
  last saw for your account. This stops a hijacked server from tricking the program into protecting your password cheaply. If you
  run a development server with cheap settings, lower the two limits in `config.properties` (see `default-config.properties`).

### Added
- Editing in another program can no longer overwrite a newer version. If the file was changed in the vault while the other program had it open, what the program saved is stored beside it as "name (edited copy)" and the vault's version is left alone.
- Moving files from the old 12.0 vault folder can no longer leave a half-copied file behind if the computer stops in the middle.
- **The Vault, as a file explorer.** Encrypt files and whole folders (a folder stays a folder, with its contents inside), browse,
  make new folders, rename, move (drag, or cut and paste), copy, search by name, and delete to a **Trash** from which you can
  restore. Each file is encrypted on this computer with its own random key; the file keys are wrapped under a vault key, and the
  vault key is wrapped under a key made from your password (Argon2id). **File contents, names and keys never reach the server.**
  On disk every file is a container with a random name and the whole folder tree, with every name, is in one encrypted index, so
  someone with your disk cannot see how your files are arranged or what they are called. See `docs/CRYPTO.md`.
- **Encrypt.** It opens your system's folder dialog first, then a list where you tick any mix of files and folders. You can also
  drag files and folders from your file manager onto the vault window, or onto a folder in it. It does not start in your home
  folder, which on Linux contains folders that programs are not allowed to read.
- **Decrypt.** Select any number of files and folders and decrypt them together to a folder you choose. Folders come back with
  their structure. If files with the same names are already there, you are asked: **Keep Both** (the new ones get a number) or
  **Overwrite**. A file only appears if it fully verified, so a damaged one never shows up half-decrypted.
- **A progress bar that counts files.** "Encrypting 12 of 340 files (1.2 GB of 4.5 GB)", with Cancel. A cancel keeps what was done.
- **Set up, unlock, lock.** The first time, you set the vault up with your password. After that it opens with your password, and
  locks (the key is wiped from memory) when you press Lock, close the window, sign out, switch user, or leave it alone for five
  minutes. Repeated wrong passwords are slowed down.
- **Changing your password keeps the vault.** The new password gets a new key slot holding the same vault key, sent in the same
  request as the new password, so the two cannot get out of step and no file has to be re-encrypted.
- **Works without the server.** A copy of your key slots is kept on this computer, so the vault still opens when the server cannot
  be reached.
- **Built-in text editor.** Double-click a text file to edit it. It is read into memory and saved back encrypted, so no decrypted
  copy ever touches the disk. Line endings and a byte order mark are kept as they were. **Picture viewer**, also from memory.
- **Open in your own program, and the changes come back.** Open a file in Word, a code editor, an image editor. A temporary
  decrypted copy is made, and whenever that program saves, the change is encrypted back into the vault by itself. Press Done when
  you finish: that saves anything pending and removes the copy. If the vault locks, or the program closes, every open file is
  saved first. If a save cannot be made the copy is kept, and the next time you unlock you are offered to save it, so an edit is
  never silently lost.
- **New file** from a template (text, Markdown, HTML, XML, JSON, Java, Python, CSS, JavaScript).
- **Hidden data (steganography).** Hide a message in a text or a picture, or hide a whole file in a picture, and take it out
  again. This hides, it does not protect: once a file leaves the vault, anyone who knows to look can read the hidden part.
- **Delete the originals** after encrypting, offered with an honest warning: files are overwritten once and deleted, which is not
  reliable on SSDs and modern file systems. It will never delete the vault, even if you choose the folder that contains it.
- **One data folder.** Logs, each account's vault and key copy, downloaded updates and the temporary editing copies all live in
  `<home>/EnglandTechnologies/ETVaultGuard` (`C:\Users\you\...` on Windows). To use another folder start the program with
  `-Detvg.dataDir=/some/folder` or set `ETVG_DATA_DIR`. A `config.properties` in that folder is read too. `vault.folder` and
  `vault.scratch-dir` (where decrypted copies are held, so you can keep plaintext on your primary drive) are described in
  `default-config.properties`.
- **Common passwords are refused.** On top of the length rule, the program now refuses well-known passwords and obvious patterns
  (a common word with a few digits, a repeated unit, a run of keyboard keys). This is a check in the program, not something the
  server can enforce; see `docs/THREAT_MODEL.md`.
- **Saved password-protection settings (pins).** After a successful sign-in the program remembers how strongly your password was
  protected. If a server later asks for weaker settings, nothing is derived or sent, and you are asked whether you really want to
  accept them (the answer is No unless an administrator changed them on purpose).
- **Stale vault data is noticed.** If the server returns older key data than this computer has already seen, the vault is not
  opened and you are told why, with a way to forget the saved copy if the server was really restored from a backup.
- Tentackle (`tentackle-core`, `tentackle-keyring` 25.21.0.0) is added as a dependency for a later opt-in device secret. Nothing
  uses it yet.

### Changed
- The vault window is more compact: the toolbar wraps, and Rename, Delete, Cut, Copy and Paste only appear when there is something
  selected, or something to paste. The folder tree uses the dark theme.
- If the vault's folder index is damaged, the previous copy is used, and if both are unreadable you are asked whether to rebuild it
  from the files; the damaged files are kept, not deleted.
- The vault can be open in only one window or program at a time. It is not available while using Switch User, and not before a
  required password change is done.

## [11.1] - 2026-12-12

### Fixed
- **Updates could not be downloaded.** "Download & Install" failed with "download not authorized" on every system,
  because the program asked the download service for the installer in a way it no longer accepts. It now asks for the
  installer type (`exe`, `deb` or `pkg`) the way the service expects.
- **The changelog was unreadable in the update window.** Its text box was white with light text; it now follows the
  dark theme like the rest of the program.
- British spellings in the program's text and documents are now American ("authorized", "organized", "analyze",
  "colors", "canceled").

## [11.0] - 2026-12-11

Works with ETVaultGuard API server 3.0.0 or later (run its `migrate` first).

### Added
- **Email address.** Creating an account now asks for one (an administrator can add it for someone they create). You can
  add, change and verify yours under **Security**. It is for reaching you and for password reset later.
- **Two-step verification.** Under **Security** you can turn on an authenticator app (Google Authenticator, Microsoft
  Authenticator, Aegis, Authy, a password manager and so on; scan the QR code or type the key) and add passkeys. After
  that, signing in asks for a code, a recovery code, or a passkey once the password is accepted. Ten one-time recovery
  codes are shown once when you turn on your first factor.
- **Passkeys** work through your web browser (Apple Passwords, Google Password Manager, Windows Hello, a password manager's
  passkeys or a security key). The program opens a page, you follow your device's prompt, and the program signs you in.
- **Confirm your email inside the program.** A 6-digit code is mailed when the account gets its address. After you sign in,
  the program offers to confirm it (or use Security, Verify Email). For an account an administrator created, choosing your
  first password also asks for the email address and confirms it.
- **Required two-step verification.** An administrator can require it of a person (Manage Users, "Require 2FA"), and the
  SuperAdmin of all admins or everyone (System Configuration). Someone who is required to use it is taken straight to the
  Security window to set it up, and cannot turn it off again.
- **Passwordless sign in.** The SuperAdmin turns on "Enable passwordless sign in" in System Configuration; each person then turns it on for their account under Security (it needs a saved passkey). The login screen
  gets a "Sign in with a passkey" button that needs no username or password.
- **Reset 2FA** in Manage Users, for an administrator helping someone who lost their phone and codes.
- Changing the email address, the authenticator app, passkeys or recovery codes asks for your password again.

## [10.0] - 2026-12-04

### !IMPORTANT!
This release is a full refactoring. It works only with the new ETVaultGuard API server (2.0.0). The old server no
longer exists, so older versions of the program will not work, and there is no upgrade path for old accounts or data.
The vault, the password manager and the settings are not part of this release yet.

### Added
- **A new way to sign in.** Your password never leaves your computer. The program turns it into a key on your
  computer (Argon2id) and sends only that key; the server stores only a hash of it. Repeated wrong passwords lock the
  account for a while, and every kind of failure looks the same, so nobody can find out which accounts exist.
- **The API server** is now its own project, reached over HTTPS only. The program no longer talks to the database
  directly.
- **Three kinds of account.** There is exactly one SuperAdmin (created on the server with `create-superadmin`),
  then administrators, then standard users. Each gets their own dashboard.
- **Create User** gives the new user a random temporary password, shown with a Copy button for you to hand over. The
  user must change it the first time they sign in.
- **Create account** on the sign-in screen, for people who have no account. It is off until the SuperAdmin switches
  it on in System Configuration, either open or with administrator approval.
- **Manage Users:** change a user's group or status, delete users, see last sign-ins, and approve people who
  registered themselves.
- **Access Control:** edit the permissions of Standard and Admin accounts, give a single user extra permissions or
  take permissions away, create your own named permission sets, and create new permissions.
- **System Configuration:** the password policy (strength, composition, length, how long a password may be used) and
  who may register.
- **Switch User** (SuperAdmin): act as another user, after confirming your own password.
- **Change Username**, **Change Password** (the old password is proven first, and your other sessions are signed
  out), **Request Deletion** (an administrator is notified), **View Logs**, **Manage Files and Folders**.
- **Update checking.** The program looks for a newer release when it starts. A release marked "Update Required"
  must be installed to keep using the program. Downloads are checked before they are run.
- **Windows installer and portable folder, and Linux packages** (.deb, .rpm, Arch, Flatpak), all built from one
  version number.

### Changed
- The license is now the PolyForm Noncommercial License 1.0.0 (source-available; no commercial use or selling access).
- Rate limits on the server count each client address separately, also when the server runs behind a tunnel.
- Password rules are set by the SuperAdmin in System Configuration and apply everywhere a password is chosen.
- Messages between users (such as deletion requests) are delivered through the server and shown when the person
  signs in.

### Removed
- Wake-on-LAN, the default account, direct database access and stored procedures, Code Cracker and Number Game.
- Code obfuscation.

### Not included yet
- Vault, Password Manager and Settings. Their buttons are on the dashboards and say they are not available yet.
- Manage Database still shows the message that it was removed for security reasons.
