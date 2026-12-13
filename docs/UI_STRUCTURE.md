# UI structure (vault-app)

How the screens are organized, and why.

## Rules

- **No globals.** A screen only gets what its constructor is given.
- **A screen does not open other screens.** It calls a callback or an interface. `Navigator` decides what is on screen.
- **The server decides.** `allowedActions` only hides buttons.

## Packages (`net.englandtechnologies.vaultApp`)

| Package | What lives there |
|---|---|
| `api` | `ApiClient` (HTTPS, typed errors), `AdminApi` (all administration calls), `LoginService`, `AccountService`, `PasswordService`, `SwitchUserService`, `Session`, `SessionManager` (keeps both sessions alive while switched). No JavaFX types. |
| `ui` | `VaultApp` (startup, cleanup), `Navigator` (what is on screen), `AppServices` (the services, created once), `NavigatorActions` (what each dashboard button does today), `LoginView`, `Alerts`, `Messages`, `Styles`. |
| `ui.dashboard` | The dashboards (see below). |
| `ui.account` | `CreateUserDialog`, `ChangePasswordDialog`, `RegisterDialog` (Create account, from the login screen). |
| `ui.admin` | `ChangeUsernameDialog`, `UserListWindow` (Manage Users), `GlobalAccessWindow` and `AccessDialog` (Access Control), `SystemPolicyDialog` (System Configuration), `CustomSetsWindow` (Custom Access Control: named permission sets), `CustomPermissionsDialog` (create and delete new permissions), `SwitchUserDialog`, `DeletionRequestFlow` (Request Deletion). |
| `logs` | `LogViewer`, `LogClearer` (View Logs). Local files, no server. |
| `files` | `ManageFiles`, `CustomMultiFileChooser`, `FolderScanner` (Manage Files and Folders). Local, no server. |
| `ui.widgets` | `PasswordStrengthIndicator`. |

`vault-core` holds everything without JavaFX: key derivation, `PasswordStrength`, `PasswordPolicy`.

## Dashboards

- `DashboardScreen`: the contract (`getView()`).
- `StandardDashboard`, `AdminDashboard`, `SuperAdminDashboard`: one class per role. Each lists the features it offers. Chosen by `DashboardFactory` from the role the server reported.
- `DashboardFeature`: every button, in order, with the server action that governs it (`users.create`, `logs.view`, ...). A button shows only if that action is in `allowedActions`. `null` means no policy action exists for it yet, so the role decides alone.
- `DashboardLayout`: the shared look (header, two-column button grid in a panel, Logout). It is the single copy of the shared layout.
- `DashboardActions`: everything a button can do. The dashboards depend only on this interface. `NavigatorActions` implements it.

### Wiring a feature

Create User, Change Password, Change Username, Manage Users, View Logs, Manage Database (shows a message that it was removed for security reasons), System Configuration, Manage Files and Folders, Switch User, Access Control and Request Deletion are wired. The Vault opens `ui.vault.VaultWindow`, which sets it up and unlocks it and then shows `ui.vault.Explorer` (folder tree, path bar, search, Encrypt, Decrypt, rename, move, copy, trash, drag and drop), with `TextEditorWindow`, `ImageViewerWindow`, `EditingPanel` (files open in other programs), `HiddenDataDialog` and `VaultDialogs` beside it. The logic is in the `vault` package (`VaultService`, `VaultStore`, `EditSessions`, `VaultCache`, `SecureDelete`, `DataMigration`, `stego/Steganography`) and the screens only call it. Password Manager and Settings are not rebuilt yet and show "... is not available yet." To wire one, build its screen and change its single method in `NavigatorActions`. Nothing else changes.

Left out on purpose: the Global option of Access Control (see below).

### Role to feature map

- Standard: Change Username, Change Password, Manage Files, Vault, Password Manager, Settings, Request Deletion.
- Admin: Standard plus Manage Users, Create User, View Logs and Access Control.
- SuperAdmin: Admin (without Request Deletion) plus Manage Database, System Configuration and Switch User. Those three are restricted to the SuperAdmin, and the server checks that too.

While the SuperAdmin acts as another user, the dashboard of that user is shown with a banner and the Logout button reads "Exit User Mode".

## Create User and Change Password

Create User has username, full name, group (Standard or Admin) and status (Enabled or Disabled). Change Password has old and new password with a strength meter. Notes:

- The password is never sent. The client derives a key and sends only that.
- The SuperAdmin choice is gone (created on the server with `create-superadmin`). "Admin" is offered to admins and the SuperAdmin only.
- Change Password has a repeat field (there is no password recovery yet, so a typo would lock the user out) and a forced mode for accounts flagged must-change, which cannot be dismissed except by Logout.
- The password policy comes from the server (System Configuration).

## Create User: the generated password

The Create User dialog no longer asks for a password. It generates a random temporary one (`PasswordGenerator` in
vault-core: securely random, 20 characters by default, always lower case, upper case, digit and special character, no
look-alike characters, longer if the password policy needs it) and shows it with **Copy** and **New** buttons. The new
user must change it at their first sign in. After the account is created the password stays on screen (marked "not shown
again") so it can still be copied. Copy puts it on the clipboard and removes it again after 60 seconds if nothing else
was copied meanwhile. The server never receives the password, only a key derived from it.

## Update checking

When the program starts it asks GitHub for the latest release (`update.releases-url`) and offers it if it is newer than
`version.properties`. A failed check (no network, GitHub down, a strange answer) is silent: it never stops the program or
forces anything. Settings: `update.check-enabled`, `update.releases-url`, `update.download-url` (see `default-config.properties`).

- **Update Required.** A release is mandatory when "Update Required" is in its *header*: the release title, a heading line of
  the notes (a line starting with #), or the first line of the notes. A mention further down does not count, and neither does
  "No update required". For a mandatory update the window offers only **Download & Install**, **Show Changelog** and **Exit
  ETVaultGuard** (closing the window is the same as Exit), and a failed download brings the offer back.
- **!IMPORTANT!.** Text under a line containing `!IMPORTANT!` (until the next heading) is shown in the offer.
- **Download.** The download service (`update.download-url`) hands out a short-lived token; the installer
  is fetched with it and the operating system (`.exe` on Windows, `.deb` on Linux, `.pkg` on macOS). The file is only handed to
  the installer if the size the server announced arrived in full and, when the release notes publish one, its SHA-256 matches.
  Otherwise it is deleted. Put lines like `SHA256 windows: <64 hex digits>` and `SHA256 linux: <64 hex digits>` in the notes;
  `./gradlew BuildFull` (or `:vault-app:releaseChecksums`) writes them to `dist/<version>/release-notes-checksums.txt`. Without
  them the download is not verified and the offer says so.
- Code: `update` package (no UI: `Versions`, `ReleaseNotes`, `UpdateChecker`, `UpdateDownloader`) and `ui.update.UpdateDialogs`.
  Started from `VaultApp.start`.

## Create account (self-registration)

The login screen shows a "Create account" button only when the server says registration is open (it asks once when the
screen appears; if the server cannot be reached or is older, no button). The dialog is the Create User dialog without
group and status, with the password typed twice. After it, the login screen opens with the username filled in and a
note: "You can sign in now" or "An administrator must approve it first". The SuperAdmin chooses the mode in System
Configuration (Self-registration). Waiting accounts show as "Pending" in Manage Users; setting them to Enabled approves them.

## Administration screens

- **Manage Users:** no Default group; other people's full names stay hidden ("***"); the per-user password expiration column is replaced by the system-wide expiration; deleting yourself leads to a deletion request.
- **Access Control:** permissions live in two templates, so the choices are Standard and Admin (SuperAdmin only). There is no Global option (it would overwrite both templates with the same values). Per user ("Manage Access") every box can be changed: a box that is on because of the user's template can be switched off for this user only (the template is untouched), and a box that is off can be switched on. The text "(from template)" only says where an "on" comes from.
- **Custom Access Control** (SuperAdmin, a button in Access Control): your own named permission sets. A set opens in the same checkbox grid as Standard and Admin, with a name field at the top when you create it. You give a set to a user from that user's Manage Access, where the sets are listed under the grid. **New Permission...** on that screen creates a brand new permission:
- **New permissions** (SuperAdmin): create a permission by name and description, or delete one that was created here. It then appears in Standard Access Control, Admin Access Control and each user's Manage Access, marked "(custom)". It has no effect until a feature checks it. Built-in permissions cannot be deleted.
- **System Configuration:** the password policy (entropy, composition, length, expiration). Lengths cannot leave 12 to 128. Composition is enforced by clients only (the server never sees a password); expiry is enforced by the server.
- **Switch User:** one dialog with the user and the SuperAdmin's password. Only the SuperAdmin; not to themselves, a disabled account or another SuperAdmin.
- **Request Deletion:** the message is stored on the server and shown to the admin when they sign in.
- **View Logs:** the application and error logs of this computer. Only the SuperAdmin may clear them.
- **Manage Files and Folders:** unchanged, local only.
