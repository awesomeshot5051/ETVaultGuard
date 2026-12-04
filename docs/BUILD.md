# Building and releasing the client

One command builds a release: `./gradlew BuildFull`. Results land in `dist/<version>/`.

## The version

It is set in one place: `gradle.properties`, `version=10.0`. That value becomes the version of every module,
the `app.version` the program reports (`version.properties`), the names of the jar and installers, and the
Windows file version (`10.0` becomes `10.0.0.0`). To release 10.1, change that one line. `VersionTest` fails
if the version inside the program ever differs from `gradle.properties`.

## Commands

| Command | Builds | Needs |
|---|---|---|
| `./gradlew :vault-app:shadowJar` | `vault-app/build/libs/ETVaultGuard-10.0-all.jar`, one jar with the program, its libraries and the JavaFX natives for both Windows and Linux | nothing extra |
| `./gradlew BuildWindows` | `ETVaultGuardSetup-10.0.exe` (installer) and `ETVaultGuard-10.0-portable/` (exe plus runtime, runs without installing) | Launch4J, NSIS (`makensis`), the Windows runtime (below) |
| `./gradlew BuildLinux` | `etvaultguard_10.0-1_amd64.deb` and `etvaultguard-10.0-1.x86_64.rpm` | nothing extra |
| `./gradlew :vault-app:buildArch` | `etvaultguard-10.0-1-x86_64.pkg.tar.*` | `makepkg` (skipped with a message if missing) |
| `./gradlew :vault-app:buildFlatpak` | a Flatpak, installed for the current user | `flatpak-builder` (skipped with a message if missing) |
| `./gradlew BuildFull` | all of the above | |

Put finished files elsewhere with `-PdistDir=/some/folder`.

## How the Windows build works

`shadowJar` (the fat jar), then `launch4jConfig` writes a Launch4J configuration from
`packaging/windows/launch4j.xml.template` (paths and the version filled in; nothing is edited by hand per release),
then `windowsRuntime` copies the bundled Java runtime next to the exe, then `launch4j` wraps the jar into
`ETVaultGuard.exe`, then `windowsInstaller` runs NSIS on `packaging/windows/ETVaultGuard.nsi`.

The exe looks for its Java in the `runtime` folder beside it, starts with the single-instance mutex
`EnglandTechnologies`, and works from its own folder, so an optional `config.properties` placed next to the exe
overrides the defaults (for example `server.url`).

Tool locations are in `gradle.properties` (`launch4jJar`, `makensis`). To use other locations on another machine,
set the same names in `~/.gradle/gradle.properties` instead of editing the file.

### The Windows runtime

`packaging/windows/runtime/` is a trimmed Windows JDK 25 made with `jlink`. It is about 49 MB, so it is not committed
(it is in `.gitignore`); a clean checkout needs it created first, and the build stops with a message if it is missing. The modules it was built with (from its `release` file):

```
java.base java.datatransfer java.xml java.prefs java.desktop java.logging java.net.http
java.transaction.xa java.sql jdk.charsets jdk.crypto.ec
```

To recreate it, use the `jmods` folder of a **Windows** JDK 25 (it must be Windows, not the Linux one):

```
jlink --module-path <windows-jdk-25>/jmods --output packaging/windows/runtime \
      --add-modules java.base,java.datatransfer,java.xml,java.prefs,java.desktop,java.logging,java.net.http,java.transaction.xa,java.sql,jdk.charsets,jdk.crypto.ec \
      --strip-debug --no-header-files --no-man-pages
```

JavaFX is not in the runtime on purpose: it is inside the fat jar.

## Publishing a release on GitHub

Releases are created as drafts with the `publishGithubRelease` task:

```
./gradlew publishGithubRelease -PdryRun=true      # shows exactly what it would do, changes nothing
./gradlew publishGithubRelease                    # creates a DRAFT release v<version> on GitHub
```

Options: `-PupdateRequired=true` (puts "Update Required" in the title, which makes the update mandatory),
`-PattachAssets=false` (skip uploading the installers and packages, which are attached by default). The repository is `githubRepo` in
`gradle.properties`. The task uses the GitHub CLI (`gh`) with its own login (run `gh auth login` once); no token is kept
in the project. The release is only a **draft**: nothing is public until you review it on GitHub and press Publish. It is not
part of `BuildFull` because it changes something outside this computer.

What it does: builds the Windows and Linux packages and their checksums, takes the `## [<version>]` section of
`CHANGELOG.md` as the release notes (the build stops if there is none; a test checks it exists), appends the `SHA256 ...`
lines, and runs `gh release create v<version> --draft ...`.

The steps for a release:

1. Set the new version in `gradle.properties` and write its section in `CHANGELOG.md`.
2. `./gradlew BuildFull` (builds everything into `dist/<version>/`).
3. Upload `ETVaultGuardSetup-<version>.exe` and the `.deb` to the download service (the Cloudflare worker), **the exact
   files from `dist/<version>/`**. The checksums are of those files: rebuilding can change the bytes of the installer, so
   do not rebuild between uploading and publishing.
4. `./gradlew publishGithubRelease -PdryRun=true`, read it, then `./gradlew publishGithubRelease`.
5. On GitHub, review the draft and press Publish. The program offers the update to users from then on.

How the program reads a release:

- The tag must be `v<version>`, for example `v10.1`. The program compares the numbers with its own version.
- The update is **mandatory** when "Update Required" is in the release title or in a heading (or the first line) of the notes.
  A mention further down the notes is ignored, and so is "No update required".
- Text under a heading containing `!IMPORTANT!` is shown in the update window.
- Lines such as `SHA256 windows: <64 hex digits>` let the program verify the download before running it.
- The program downloads `.exe` (Windows) or `.deb` (Linux) from the download service.

## Things to know

- **The exe asks for administrator rights** (`packaging/windows/requireAdmin.manifest`).
  The current client does not obviously need them. To run as a normal user, change `requireAdministrator` to
  `asInvoker` in that file and in `ETVaultGuard.nsi` (`RequestExecutionLevel`), and test the Windows event log
  logging.
- **The exe is not signed**, so Windows SmartScreen and some antivirus programs may warn. Launch4J says the same.
- **The Debian package's Maintainer line** comes from the `DEBFULLNAME` and `DEBEMAIL` environment variables of whoever
  builds it, not from the build file.
- **The Linux packages run the jar with the system's `java`**, which must be Java 25 or newer (the Arch package
  declares it; the .deb and .rpm do not).
- **The Flatpak is untested.** Its runtime has no Java in it, so it will probably need the OpenJDK SDK extension before
  it runs. See [ROADMAP.md](../ROADMAP.md).
