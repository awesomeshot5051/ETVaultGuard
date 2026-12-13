package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.crypto.vault.VaultEntry;
import net.englandtechnologies.crypto.vault.VaultKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Editing a vault file in another program: the decrypted copy, getting changes back without anyone pressing a
 * button (for programs that save in place and for programs that save by replacing the file), finishing, discarding,
 * locking, and what happens after a crash. A fake program stands in for Word or GIMP.
 */
class EditSessionsTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final UUID ROOT = VaultEntry.ROOT;

    @TempDir Path work;
    VaultKey key;
    VaultStore store;
    Path scratch;
    EditSessions sessions;
    List<Path> opened = new CopyOnWriteArrayList<>();
    List<String> problems = new CopyOnWriteArrayList<>();
    List<String> saves = new CopyOnWriteArrayList<>();
    boolean openerFails;

    @BeforeEach
    void setUp() throws IOException {
        key = VaultKey.generate();
        store = VaultStore.open(USER, key, 1, work.resolve("vault"));
        scratch = work.resolve("scratch");
        sessions = newSessions();
    }

    private EditSessions newSessions() {
        return new EditSessions(store, USER, scratch, file -> {
            if (openerFails) {
                throw new IOException("no program for this file");
            }
            opened.add(file);
        }, new EditSessions.Events() {
            @Override
            public void saved(EditSessions.Session session, VaultEntry updated) {
                saves.add(session.name());
            }

            @Override
            public void problem(EditSessions.Session session, String message) {
                problems.add(message);
            }
        }, 20, 80);
    }

    @AfterEach
    void tearDown() {
        sessions.close();
        store.close();
        key.close();
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        long end = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < end) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(10);
        }
        throw new AssertionError("timed out waiting for: " + what);
    }

    private String text(VaultEntry e) throws IOException {
        return new String(store.readBytes(e.id(), 1_000_000), StandardCharsets.UTF_8);
    }

    private VaultEntry fileWith(String name, String content) throws IOException {
        return store.createFile(ROOT, name, content.getBytes(StandardCharsets.UTF_8), "text/plain");
    }

    /** What a program that saves in place does. */
    private static void saveInPlace(Path file, String content) throws IOException {
        Files.writeString(file, content);
    }

    /** What most editors and office programs do: write a new file and replace the old one with it. */
    private static void saveByReplacing(Path file, String content) throws IOException {
        Path temp = file.resolveSibling(".~tmp-" + file.getFileName());
        Files.writeString(temp, content);
        Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    private long countIn(Path dir) throws IOException {
        if (!Files.exists(dir)) {
            return 0;
        }
        try (Stream<Path> s = Files.list(dir)) {
            return s.count();
        }
    }

    // ------------------------------------------------------------------ a newer version made meanwhile

    @Test
    void aSaveNeverOverwritesAVersionMadeInTheVaultMeanwhile() throws Exception {
        VaultEntry f = fileWith("report.txt", "original");
        EditSessions.Session s = sessions.open(f.id());

        // Someone (the built-in editor, another window) changes the content while the other program has its copy open.
        store.replaceContent(f.id(), "newer in the vault".getBytes(StandardCharsets.UTF_8));
        saveInPlace(s.file(), "edited in the other program");

        await(() -> !problems.isEmpty(), "the conflict to be reported");

        assertEquals("newer in the vault", text(store.get(f.id()).orElseThrow()), "the vault's version is untouched");
        VaultEntry copy = store.children(ROOT).stream().filter(e -> e.name().equals("report (edited copy).txt")).findFirst().orElseThrow();
        assertEquals("edited in the other program", text(copy), "the other program's version is kept beside it");
        assertTrue(problems.getFirst().contains("edited copy"), problems.getFirst());
    }

    @Test
    void afterAConflictLaterSavesAreBasedOnTheVaultsVersion() throws Exception {
        VaultEntry f = fileWith("a.txt", "one");
        EditSessions.Session s = sessions.open(f.id());
        store.replaceContent(f.id(), "two".getBytes(StandardCharsets.UTF_8));
        saveInPlace(s.file(), "three");
        await(() -> !problems.isEmpty(), "the conflict");
        int before = store.children(ROOT).size();

        saveByReplacing(s.file(), "four");
        await(() -> "four".equals(readQuietly(f.id())), "the later save to land in the file itself");

        assertEquals(before, store.children(ROOT).size(), "no second copy is made for a save that does not conflict");
    }

    private String readQuietly(UUID id) {
        try {
            return new String(store.readBytes(id, 1_000_000), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }

    // ------------------------------------------------------------------ opening

    @Test
    void openingDecryptsACopyUnderTheAccountsScratchFolderAndStartsTheOtherProgram() throws Exception {
        VaultEntry f = fileWith("report.txt", "original");

        EditSessions.Session s = sessions.open(f.id());

        assertEquals(1, opened.size());
        assertEquals(s.file(), opened.getFirst());
        assertEquals("original", Files.readString(s.file()));
        assertEquals("report.txt", s.file().getFileName().toString(), "the program sees the real name and extension");
        assertTrue(s.file().startsWith(scratch.resolve(USER.toString())));
        assertFalse(s.hasUnsavedChanges());
        assertNull(s.lastSavedAt());
        assertTrue(sessions.any());
    }

    @Test
    void theScratchFolderIsPrivateWhereThatIsSupported() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        EditSessions.Session s = sessions.open(fileWith("a.txt", "x").id());
        assertEquals("rwx------", java.nio.file.attribute.PosixFilePermissions.toString(
                Files.getPosixFilePermissions(s.file().getParent())));
    }

    @Test
    void openingTheSameFileAgainReusesTheCopyAndAsksTheProgramAgain() throws Exception {
        VaultEntry f = fileWith("a.txt", "x");
        EditSessions.Session first = sessions.open(f.id());
        EditSessions.Session second = sessions.open(f.id());
        assertSame(first, second);
        assertEquals(2, opened.size());
        assertEquals(1, sessions.sessions().size());
    }

    @Test
    void ifNoProgramCanBeStartedNothingIsLeftOnDisk() throws Exception {
        VaultEntry f = fileWith("a.txt", "secret plaintext");
        openerFails = true;
        assertThrows(IOException.class, () -> sessions.open(f.id()));
        assertFalse(sessions.any());
        assertEquals(0, countIn(scratch.resolve(USER.toString())));
    }

    @Test
    void aMissingFileOrAFolderCannotBeOpened() throws Exception {
        assertThrows(StoreException.class, () -> sessions.open(UUID.randomUUID()));
        VaultEntry folder = store.createFolder(ROOT, "F");
        assertThrows(StoreException.class, () -> sessions.open(folder.id()));
        assertEquals(0, countIn(scratch.resolve(USER.toString())));
    }

    // ------------------------------------------------------------------ changes come back by themselves

    @Test
    void aChangeSavedInPlaceComesBackIntoTheVaultOnItsOwn() throws Exception {
        VaultEntry f = fileWith("report.txt", "original");
        EditSessions.Session s = sessions.open(f.id());

        saveInPlace(s.file(), "edited by the other program");

        await(() -> s.lastSavedAt() != null, "the change to be saved");
        VaultEntry now = store.get(f.id()).orElseThrow();
        assertEquals("edited by the other program", text(now));
        assertEquals(f.id(), now.id(), "the same entry");
        assertEquals("report.txt", now.name());
        assertNotEquals(f.contentId(), now.contentId());
        assertFalse(s.hasUnsavedChanges());
    }

    @Test
    void aChangeSavedByReplacingTheFileComesBackToo() throws Exception {
        VaultEntry f = fileWith("doc.txt", "original");
        EditSessions.Session s = sessions.open(f.id());

        saveByReplacing(s.file(), "replaced");

        await(() -> s.lastSavedAt() != null, "the replaced file to be saved");
        assertEquals("replaced", text(store.get(f.id()).orElseThrow()));
    }

    @Test
    void severalSavesInARowAllEndUpInTheVault() throws Exception {
        VaultEntry f = fileWith("doc.txt", "v0");
        EditSessions.Session s = sessions.open(f.id());
        for (int i = 1; i <= 3; i++) {
            String content = "version " + i;
            saveByReplacing(s.file(), content);
            await(() -> {
                try {
                    return text(store.get(f.id()).orElseThrow()).equals(content);
                } catch (IOException e) {
                    return false;
                }
            }, content + " to be saved");
        }
        assertEquals("version 3", text(store.get(f.id()).orElseThrow()));
        assertEquals(1, store.children(ROOT).size());
        // Each save replaced the previous container: one container for the one file.
        try (Stream<Path> walk = Files.walk(work.resolve("vault/data"))) {
            assertEquals(1, walk.filter(p -> p.toString().endsWith(".etvg")).count());
        }
    }

    @Test
    void aFileStillBeingWrittenIsNotSavedHalfWritten() throws Exception {
        VaultEntry f = fileWith("big.txt", "original");
        EditSessions.Session s = sessions.open(f.id());
        // The program keeps writing for longer than the quiet time, a little at a time.
        long end = System.currentTimeMillis() + 400;
        StringBuilder written = new StringBuilder();
        while (System.currentTimeMillis() < end) {
            written.append("chunk ");
            saveInPlace(s.file(), written.toString());
            Thread.sleep(10);
            assertEquals("original", text(store.get(f.id()).orElseThrow()), "nothing saved while it was still being written");
        }
        await(() -> s.lastSavedAt() != null, "the finished file to be saved");
        assertEquals(written.toString(), text(store.get(f.id()).orElseThrow()));
    }

    @Test
    void nothingIsSavedWhileNothingChanges() throws Exception {
        VaultEntry f = fileWith("a.txt", "x");
        EditSessions.Session s = sessions.open(f.id());
        Thread.sleep(400);
        assertTrue(saves.isEmpty());
        assertEquals(f.contentId(), store.get(f.id()).orElseThrow().contentId());
        assertFalse(s.hasUnsavedChanges());
    }

    // ------------------------------------------------------------------ finishing

    @Test
    void finishingSavesWhatIsPendingAndRemovesTheCopy() throws Exception {
        VaultEntry f = fileWith("a.txt", "original");
        EditSessions.Session s = sessions.open(f.id());
        Path dir = s.file().getParent();
        saveInPlace(s.file(), "last words");

        assertTrue(sessions.finish(s));

        assertEquals("last words", text(store.get(f.id()).orElseThrow()), "saved at once, without waiting for the quiet time");
        assertFalse(Files.exists(dir));
        assertFalse(sessions.any());
    }

    @Test
    void finishingWithNothingChangedJustRemovesTheCopy() throws Exception {
        VaultEntry f = fileWith("a.txt", "same");
        EditSessions.Session s = sessions.open(f.id());
        assertTrue(sessions.finish(s));
        assertEquals(f.contentId(), store.get(f.id()).orElseThrow().contentId());
        assertEquals(0, countIn(scratch.resolve(USER.toString())));
    }

    @Test
    void ifTheFinalSaveFailsTheCopyAndTheSessionStayAndNothingIsLost() throws Exception {
        VaultEntry f = fileWith("a.txt", "original");
        EditSessions.Session s = sessions.open(f.id());
        saveInPlace(s.file(), "important edit");
        store.setFaults(step -> {
            if (step.equals("container-written")) {
                throw new IOException("disk full");
            }
        });

        assertFalse(sessions.finish(s));

        assertTrue(sessions.any(), "still open");
        assertEquals("important edit", Files.readString(s.file()), "the edit is still on disk");
        assertNotNull(s.problem());
        assertFalse(problems.isEmpty());
        store.setFaults(step -> {
        });
        assertTrue(sessions.finish(s), "and it can be finished once the problem is gone");
        assertEquals("important edit", text(store.get(f.id()).orElseThrow()));
    }

    @Test
    void discardingRemovesTheCopyWithoutSaving() throws Exception {
        VaultEntry f = fileWith("a.txt", "original");
        EditSessions.Session s = sessions.open(f.id());
        saveInPlace(s.file(), "changed my mind");

        sessions.discard(s);

        assertEquals("original", text(store.get(f.id()).orElseThrow()));
        assertFalse(Files.exists(s.file()));
        assertFalse(sessions.any());
    }

    // ------------------------------------------------------------------ locking

    @Test
    void lockingSavesEveryOpenFileThenRemovesEveryCopy() throws Exception {
        VaultEntry a = fileWith("a.txt", "A");
        VaultEntry b = fileWith("b.txt", "B");
        EditSessions.Session sa = sessions.open(a.id());
        EditSessions.Session sb = sessions.open(b.id());
        saveInPlace(sa.file(), "A edited");
        saveInPlace(sb.file(), "B edited");

        List<String> failed = sessions.closeAll();

        assertTrue(failed.isEmpty());
        assertEquals("A edited", text(store.get(a.id()).orElseThrow()));
        assertEquals("B edited", text(store.get(b.id()).orElseThrow()));
        assertEquals(0, countIn(scratch.resolve(USER.toString())));
        assertFalse(sessions.any());
    }

    @Test
    void lockingNamesTheFilesThatCouldNotBeSavedAndKeepsTheirCopies() throws Exception {
        VaultEntry a = fileWith("a.txt", "A");
        EditSessions.Session sa = sessions.open(a.id());
        saveInPlace(sa.file(), "A edited");
        store.setFaults(step -> {
            if (step.equals("container-written")) {
                throw new IOException("disk full");
            }
        });

        List<String> failed = sessions.closeAll();

        assertEquals(List.of("a.txt"), failed);
        assertEquals("A edited", Files.readString(sa.file()), "kept, so nothing is lost");
        store.setFaults(step -> {
        });
    }

    @Test
    void aFileDeletedFromTheVaultWhileOpenIsReportedAndItsEditsAreKept() throws Exception {
        VaultEntry f = fileWith("a.txt", "original");
        EditSessions.Session s = sessions.open(f.id());
        store.deleteForever(List.of(f.id()));

        saveInPlace(s.file(), "edit of a deleted file");

        await(() -> s.problem() != null, "the problem to be reported");
        assertTrue(s.problem().contains("deleted"));
        assertEquals("edit of a deleted file", Files.readString(s.file()));
        assertEquals(List.of("a.txt"), sessions.closeAll(), "nothing is thrown away: the edit is offered back after a restart");
    }

    // ------------------------------------------------------------------ after a crash

    @Test
    void whatACrashLeftBehindIsOfferedBackAndSavedIntoTheVault() throws Exception {
        VaultEntry f = fileWith("report.txt", "original");
        EditSessions.Session s = sessions.open(f.id());
        saveInPlace(s.file(), "edit that never reached the vault");
        // The program dies here: no finish, no save. A new run starts with a new manager.
        sessions.close();
        sessions = newSessions();

        List<Path> leftovers = sessions.leftovers(scratch);
        assertEquals(1, leftovers.size());
        assertEquals(1, sessions.importLeftovers(scratch));

        VaultEntry recovered = store.children(store.ensureFolder(store.ensureFolder(ROOT, VaultStore.RECOVERED).id(),
                EditSessions.UNSAVED_FOLDER).id()).getFirst();
        assertEquals("report.txt", recovered.name());
        assertEquals("edit that never reached the vault", text(recovered));
        assertEquals(0, countIn(scratch.resolve(USER.toString())), "and the plaintext is gone");
        assertEquals("original", text(store.get(f.id()).orElseThrow()), "the original entry is untouched");
    }

    @Test
    void leftoversCanAlsoBeDiscarded() throws Exception {
        EditSessions.Session s = sessions.open(fileWith("a.txt", "x").id());
        saveInPlace(s.file(), "unwanted");
        sessions.close();
        sessions = newSessions();
        sessions.discardLeftovers(scratch);
        assertEquals(0, countIn(scratch.resolve(USER.toString())));
        assertTrue(store.children(ROOT).stream().noneMatch(e -> e.name().equals(VaultStore.RECOVERED)));
    }

    @Test
    void aCopyThatWasAlreadySavedIsWipedAtTheNextStartNotOfferedAgain() throws Exception {
        Path dir = Files.createDirectories(scratch.resolve(USER.toString()).resolve(UUID.randomUUID().toString()));
        Files.writeString(dir.resolve("done.txt"), "already in the vault");
        Files.createFile(dir.resolve(".saved"));
        assertTrue(sessions.leftovers(scratch).isEmpty());
        assertFalse(Files.exists(dir), "wiped");
        assertEquals(0, sessions.importLeftovers(scratch));
    }

    @Test
    void anotherAccountsLeftoversAreNotMine() throws Exception {
        Path other = Files.createDirectories(scratch.resolve(UUID.randomUUID().toString()).resolve("session"));
        Files.writeString(other.resolve("theirs.txt"), "someone else's");
        assertTrue(sessions.leftovers(scratch).isEmpty());
        assertEquals(0, sessions.importLeftovers(scratch));
        assertTrue(Files.exists(other.resolve("theirs.txt")), "never touched");
    }

    @Test
    void aSessionThatIsOpenIsNeverMistakenForALeftover() throws Exception {
        sessions.open(fileWith("a.txt", "x").id());
        assertTrue(sessions.leftovers(scratch).isEmpty());
    }
}
