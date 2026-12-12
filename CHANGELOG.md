# Changelog

All notable changes to ETVaultGuard, newest first. A version's section is used as the release notes by
`./gradlew publishGithubRelease`.

A release is a *mandatory* update when "Update Required" is in its title or in a heading of its notes. Text under a
heading containing `!IMPORTANT!` is shown to users in the update window.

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
