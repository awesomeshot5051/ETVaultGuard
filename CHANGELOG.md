# Changelog

All notable changes to ETVaultGuard, newest first. A version's section is used as the release notes by
`./gradlew publishGithubRelease`.

A release is a *mandatory* update when "Update Required" is in its title or in a heading of its notes. Text under a
heading containing `!IMPORTANT!` is shown to users in the update window.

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
