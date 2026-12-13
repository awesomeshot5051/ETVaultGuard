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
