package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.vault.KeySlot;
import net.englandtechnologies.crypto.vault.SlotType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The local copy of the key slots, and the unlock throttle.
 */
class VaultCacheTest {

    private static final String ID = "11111111-2222-3333-4444-555555555555";

    private static VaultCache.Entry entry(int revision) {
        byte[] salt = new byte[16];
        salt[3] = 9;
        KeySlot slot = new KeySlot(UUID.fromString("71f5c0b9-da29-43db-9e09-f9ca7299eaf9"), SlotType.PASSWORD, 1, 0, 1, new byte[60]);
        return new VaultCache.Entry(ID, "bob", salt, new KdfParameters(3, 65536, 4), 1, revision, List.of(slot));
    }

    @Test
    void anEntryComesBackExactly(@TempDir Path dir) throws IOException {
        VaultCache cache = new VaultCache(dir);
        cache.save(entry(4));
        VaultCache.Entry back = cache.load(ID).orElseThrow();
        assertEquals("bob", back.username());
        assertEquals(4, back.revision());
        assertArrayEquals(entry(4).salt(), back.salt());
        assertEquals(new KdfParameters(3, 65536, 4), back.params());
        assertEquals(entry(4).slots(), back.slots());
    }

    private static final java.time.Instant AT = java.time.Instant.parse("2026-12-16T20:00:00.123Z");

    @Test
    void aBackupIsADatedOwnerOnlyCopyThatLeavesTheCurrentCopyAlone(@TempDir Path dir) throws IOException {
        VaultCache cache = new VaultCache(dir);
        cache.save(entry(7));

        String name = cache.backUpSlots(entry(4), "repair", AT);

        assertEquals("slots-before-repair-20261216-200000123.json", name);
        Path file = dir.resolve(ID).resolve(name);
        assertTrue(Files.isRegularFile(file));
        if (Files.getFileStore(file).supportsFileAttributeView("posix")) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        }
        assertTrue(Files.readString(file).contains("\"revision\":4"), "the copy holds the revision that was replaced");
        assertEquals(7, cache.load(ID).orElseThrow().revision(), "the current copy is not touched");
    }

    @Test
    void aBackupNeverOverwritesAnEarlierOne(@TempDir Path dir) throws IOException {
        VaultCache cache = new VaultCache(dir);
        String first = cache.backUpSlots(entry(4), "repair", AT);
        String before = Files.readString(dir.resolve(ID).resolve(first));
        assertThrows(IOException.class, () -> cache.backUpSlots(entry(5), "repair", AT));
        assertEquals(before, Files.readString(dir.resolve(ID).resolve(first)), "the first copy is untouched");
        String later = cache.backUpSlots(entry(5), "repair", AT.plusMillis(1));
        assertTrue(!later.equals(first));
    }

    @Test
    void aBackupReasonIsOnlyLowerCaseLettersAndDashes(@TempDir Path dir) {
        VaultCache cache = new VaultCache(dir);
        for (String bad : new String[]{"", "Repair", "../x", "a b", "a_b", "-a", "a-", "a--b", "re\npair"}) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> cache.backUpSlots(entry(1), bad, AT), bad);
        }
        assertFalse(Files.exists(dir.resolve(ID)), "nothing was written");
    }

    @Test
    void aCopyThatDoesNotReadBackTheSameIsRemovedAndRefused(@TempDir Path dir) throws IOException {
        VaultCache cache = new VaultCache(dir);
        // Damage the finished copy the way a failing disk or a full file system might: a different revision, an unreadable file, an empty file.
        java.util.List<java.util.function.Consumer<Path>> damages = List.of(
                file -> write(file, Files.exists(file) ? read(file).replace("\"revision\":4", "\"revision\":3") : ""),
                file -> write(file, "{ not json"),
                file -> write(file, ""));
        for (java.util.function.Consumer<Path> damage : damages) {
            IOException e = assertThrows(IOException.class, () -> cache.backUpSlots(entry(4), "repair", AT, damage));
            assertTrue(e.getMessage().contains("could not be verified"), e.getMessage());
            try (var files = Files.list(dir.resolve(ID))) {
                assertEquals(0, files.filter(p -> p.getFileName().toString().startsWith("slots-before-")).count(),
                        "no unverified copy is left behind");
            }
        }
    }

    private static String read(Path file) {
        try {
            return Files.readString(file);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static void write(Path file, String content) {
        try {
            Files.writeString(file, content);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    @Test
    void noFileMeansNoEntry(@TempDir Path dir) {
        assertTrue(new VaultCache(dir).load(ID).isEmpty());
    }

    @Test
    void aDamagedOrForeignFileIsTreatedAsMissing(@TempDir Path dir) throws IOException {
        VaultCache cache = new VaultCache(dir);
        Files.createDirectories(dir.resolve(ID));
        Files.writeString(dir.resolve(ID).resolve("slots.json"), "{ this is not json");
        assertTrue(cache.load(ID).isEmpty());
        cache.save(entry(1));
        // The same content under another account's name must not be accepted as theirs.
        String other = "99999999-2222-3333-4444-555555555555";
        Files.createDirectories(dir.resolve(other));
        Files.copy(dir.resolve(ID).resolve("slots.json"), dir.resolve(other).resolve("slots.json"));
        assertTrue(cache.load(other).isEmpty());
    }

    @Test
    void anIdThatIsNotAUuidCannotReachOutsideTheFolder(@TempDir Path dir) {
        VaultCache cache = new VaultCache(dir);
        assertThrows(IllegalArgumentException.class, () -> cache.load("../../etc/passwd"));
        assertThrows(IllegalArgumentException.class, () -> cache.setFolder("..", dir));
    }

    @Test
    void savingReplacesAndLeavesNoTemporaryFiles(@TempDir Path dir) throws IOException {
        VaultCache cache = new VaultCache(dir);
        cache.save(entry(1));
        cache.save(entry(2));
        assertEquals(2, cache.load(ID).orElseThrow().revision());
        try (var files = Files.list(dir.resolve(ID))) {
            assertEquals(2, files.count(), "slots.json and the username hint, nothing temporary");
        }
    }

    @Test
    void theFileIsPrivateToTheUserWhereThatIsSupported(@TempDir Path dir) throws IOException {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        new VaultCache(dir).save(entry(1));
        assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(
                Files.getPosixFilePermissions(dir.resolve(ID).resolve("slots.json"))));
    }

    @Test
    void forgettingTheSlotsKeepsTheChosenFolder(@TempDir Path dir) throws IOException {
        VaultCache cache = new VaultCache(dir);
        cache.save(entry(1));
        cache.setFolder(ID, dir.resolve("my vault"));
        cache.forgetSlots(ID);
        assertTrue(cache.load(ID).isEmpty());
        assertEquals(dir.resolve("my vault").toAbsolutePath().normalize(), cache.folder(ID).orElseThrow());
    }

    @Test
    void aUsernameHintSitsBesideTheSlotsAndIsNeverReadBack(@TempDir Path dir) throws IOException {
        VaultCache cache = new VaultCache(dir);
        cache.save(entry(1));
        assertEquals("bob", Files.readString(dir.resolve(ID).resolve("username.txt")));
        Files.writeString(dir.resolve(ID).resolve("username.txt"), "someone else");
        assertEquals("bob", cache.load(ID).orElseThrow().username());
    }

    @Test
    void noChosenFolderMeansEmpty(@TempDir Path dir) {
        assertFalse(new VaultCache(dir).folder(ID).isPresent());
    }

    // ------------------------------------------------------------------ throttle

    @Test
    void theFirstTwoWrongPasswordsCostNothingThenTheWaitDoubles() {
        long[] now = {1_000_000};
        UnlockThrottle t = new UnlockThrottle(() -> now[0]);
        t.failed();
        t.failed();
        assertEquals(0, t.waitSeconds());
        t.failed();
        assertEquals(2, t.waitSeconds());
        now[0] += 2_000;
        assertEquals(0, t.waitSeconds());
        t.failed();
        assertEquals(4, t.waitSeconds());
        now[0] += 4_000;
        t.failed();
        assertEquals(8, t.waitSeconds());
    }

    @Test
    void theWaitNeverPassesAMinuteAndASuccessResetsEverything() {
        long[] now = {0};
        UnlockThrottle t = new UnlockThrottle(() -> now[0]);
        for (int i = 0; i < 40; i++) {
            t.failed();
        }
        assertEquals(60, t.waitSeconds());
        t.succeeded();
        assertEquals(0, t.waitSeconds());
        t.failed();
        t.failed();
        assertEquals(0, t.waitSeconds());
    }
}
