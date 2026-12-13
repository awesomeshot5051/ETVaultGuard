package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.crypto.vault.FileCrypto;
import net.englandtechnologies.crypto.vault.VaultEntry;
import net.englandtechnologies.crypto.vault.VaultException;
import net.englandtechnologies.crypto.vault.VaultIndex;
import net.englandtechnologies.crypto.vault.VaultKey;
import net.englandtechnologies.vaultApp.vault.StoreException.Kind;
import net.englandtechnologies.vaultApp.vault.VaultStore.Progress;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The vault as a file explorer: the tree and its rules, adding and decrypting several files and whole folders,
 * what stays on disk, and what happens when a write is interrupted or the index is damaged.
 */
class VaultStoreTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final UUID ROOT = VaultEntry.ROOT;

    @TempDir Path work;
    VaultKey key;
    Path vault;
    Path source;
    Path out;
    Path scratch;
    VaultStore store;

    @BeforeEach
    void setUp() throws IOException {
        key = VaultKey.generate();
        vault = work.resolve("vault");
        source = Files.createDirectories(work.resolve("source"));
        out = Files.createDirectories(work.resolve("out"));
        scratch = Files.createDirectories(work.resolve("scratch"));
        store = VaultStore.open(USER, key, 1, vault);
    }

    @AfterEach
    void tearDown() {
        store.close();
        key.close();
    }

    // ------------------------------------------------------------------ helpers

    private Path file(String relative, String content) throws IOException {
        Path p = source.resolve(relative);
        Files.createDirectories(p.getParent());
        Files.writeString(p, content);
        return p;
    }

    private VaultEntry childNamed(UUID parent, String name) {
        return store.children(parent).stream().filter(e -> e.name().equals(name)).findFirst()
                .orElseThrow(() -> new AssertionError("no \"" + name + "\" in " + store.children(parent).stream().map(VaultEntry::name).toList()));
    }

    private String text(VaultEntry file) throws IOException {
        return new String(store.readBytes(file.id(), 10_000_000), StandardCharsets.UTF_8);
    }

    private void reopen() throws IOException {
        store.close();
        store = VaultStore.open(USER, key, 1, vault);
    }

    private static StoreException rule(Runnable action, Kind kind) {
        StoreException e = assertThrows(StoreException.class, action::run);
        assertEquals(kind, e.kind());
        return e;
    }

    private interface Throwing {
        void run() throws IOException;
    }

    private static StoreException ruleIo(Throwing action, Kind kind) {
        StoreException e = assertThrows(StoreException.class, action::run);
        assertEquals(kind, e.kind());
        return e;
    }

    private List<Path> containers() throws IOException {
        try (Stream<Path> walk = Files.walk(vault.resolve("data"))) {
            return walk.filter(p -> p.getFileName().toString().endsWith(".etvg")).toList();
        }
    }

    private long countIn(Path dir) throws IOException {
        try (Stream<Path> s = Files.list(dir)) {
            return s.count();
        }
    }

    // ------------------------------------------------------------------ adding: files and real folders

    @Test
    void aFolderIsAddedAsARealFolderWithItsContentsInside() throws IOException {
        file("proj/a.txt", "alpha");
        file("proj/sub/b.txt", "beta");
        file("proj/sub/deeper/c.bin", "gamma");

        VaultStore.AddResult result = store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);

        assertEquals(3, result.filesAdded());
        assertEquals(3, result.foldersCreated(), "proj, sub and deeper are real folders");
        assertTrue(result.problems().isEmpty());
        assertEquals(1, store.children(ROOT).size(), "only the folder is at the top, not its files");
        VaultEntry proj = childNamed(ROOT, "proj");
        assertTrue(proj.isFolder());
        assertEquals("alpha", text(childNamed(proj.id(), "a.txt")));
        VaultEntry sub = childNamed(proj.id(), "sub");
        assertEquals("beta", text(childNamed(sub.id(), "b.txt")));
        assertEquals("gamma", text(childNamed(childNamed(sub.id(), "deeper").id(), "c.bin")));
    }

    @Test
    void filesAndFoldersCanBeAddedTogetherInOneCall() throws IOException {
        Path loose = file("loose.txt", "one");
        file("dir/inner.txt", "two");
        VaultStore.AddResult result = store.addPaths(ROOT, List.of(loose, source.resolve("dir")), null, null);
        assertEquals(2, result.filesAdded());
        assertEquals(1, result.foldersCreated());
        assertEquals(List.of("dir", "loose.txt"), store.children(ROOT).stream().map(VaultEntry::name).toList());
    }

    @Test
    void anEmptyFolderIsKeptToo() throws IOException {
        Files.createDirectories(source.resolve("empty/inner"));
        VaultStore.AddResult result = store.addPaths(ROOT, List.of(source.resolve("empty")), null, null);
        assertEquals(0, result.filesAdded());
        assertEquals(2, result.foldersCreated());
        assertTrue(childNamed(childNamed(ROOT, "empty").id(), "inner").isFolder());
    }

    @Test
    void addingIntoAFolderPutsFilesThere() throws IOException {
        VaultEntry docs = store.createFolder(ROOT, "Docs");
        store.addPaths(docs.id(), List.of(file("a.txt", "x")), null, null);
        assertEquals(0, store.children(ROOT).stream().filter(e -> !e.isFolder()).count());
        assertEquals("x", text(childNamed(docs.id(), "a.txt")));
    }

    @Test
    void addingTheSameFolderAgainMergesAndNeverReplaces() throws IOException {
        file("proj/a.txt", "first");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        Files.writeString(source.resolve("proj/a.txt"), "second");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);

        assertEquals(1, store.children(ROOT).size(), "one proj folder, merged");
        VaultEntry proj = childNamed(ROOT, "proj");
        assertEquals("first", text(childNamed(proj.id(), "a.txt")));
        assertEquals("second", text(childNamed(proj.id(), "a (1).txt")));
    }

    @Test
    void linksAndOtherNonFilesAreSkippedNeverFollowed() throws IOException {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        file("proj/real.txt", "real");
        Path outside = file("../outside-secret.txt", "must not be added");
        Files.createSymbolicLink(source.resolve("proj/link.txt"), outside);
        Files.createSymbolicLink(source.resolve("proj/dirlink"), source.resolve("proj"));

        VaultStore.AddResult result = store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        assertEquals(1, result.filesAdded());
        assertEquals(2, result.skipped());
        assertEquals(List.of("real.txt"), store.children(childNamed(ROOT, "proj").id()).stream().map(VaultEntry::name).toList());
        // A link given directly is skipped as well.
        assertEquals(1, store.addPaths(ROOT, List.of(source.resolve("proj/link.txt")), null, null).skipped());
    }

    @Test
    void oneUnreadableFileIsReportedAndTheRestGoOn() throws IOException {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        org.junit.jupiter.api.Assumptions.assumeFalse("root".equals(System.getProperty("user.name")));
        Path locked = file("proj/locked.txt", "secret");
        file("proj/fine.txt", "fine");
        Files.setPosixFilePermissions(locked, java.nio.file.attribute.PosixFilePermissions.fromString("---------"));
        try {
            VaultStore.AddResult result = store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
            assertEquals(1, result.filesAdded());
            assertEquals(1, result.problems().size());
            assertTrue(result.problems().getFirst().contains("locked.txt"));
        } finally {
            Files.setPosixFilePermissions(locked, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        }
    }

    @Test
    void aFileSystemNameWithASlashLookalikeOrControlCharIsMadeValid() throws IOException {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        Path odd = source.resolve("tab\there\\back.txt");
        Files.writeString(odd, "x");
        VaultStore.AddResult result = store.addPaths(ROOT, List.of(odd), null, null);
        assertEquals(1, result.filesAdded());
        assertTrue(VaultStore.isValidName(store.children(ROOT).getFirst().name()));
    }

    // ------------------------------------------------------------------ progress

    @Test
    void progressCountsFilesAndBytesAgainstTotalsKnownUpFront() throws IOException {
        file("proj/a.txt", "a".repeat(1000));
        file("proj/sub/b.txt", "b".repeat(2000));
        file("proj/sub/c.txt", "c".repeat(3000));
        List<Progress> seen = new CopyOnWriteArrayList<>();

        store.addPaths(ROOT, List.of(source.resolve("proj")), seen::add, null);

        assertFalse(seen.isEmpty());
        Progress first = seen.getFirst();
        assertEquals(0, first.filesDone());
        assertEquals(3, first.filesTotal(), "the total is known before the first file");
        assertEquals(6000, first.bytesTotal());
        Progress last = seen.getLast();
        assertEquals(3, last.filesDone());
        assertEquals(3, last.filesTotal());
        assertEquals(6000, last.bytesDone());
        long files = 0;
        long bytes = 0;
        for (Progress p : seen) {
            assertTrue(p.filesDone() >= files, "files never go backwards");
            assertTrue(p.bytesDone() >= bytes, "bytes never go backwards");
            files = p.filesDone();
            bytes = p.bytesDone();
        }
        assertTrue(seen.stream().anyMatch(p -> !p.current().isEmpty()), "the current file name is reported");
    }

    @Test
    void cancelingKeepsWhatWasAlreadyAddedAndLeavesNothingHalfWritten() throws IOException {
        for (int i = 0; i < 10; i++) {
            file("proj/f" + i + ".txt", "x".repeat(5000));
        }
        AtomicInteger done = new AtomicInteger();
        VaultStore.AddResult result = store.addPaths(ROOT, List.of(source.resolve("proj")),
                p -> done.set((int) p.filesDone()), () -> done.get() >= 3);

        assertTrue(result.canceled());
        assertTrue(result.filesAdded() >= 3 && result.filesAdded() < 10, "added " + result.filesAdded());
        reopen();
        assertEquals(result.filesAdded(), store.children(childNamed(ROOT, "proj").id()).size(), "what was added is saved");
        assertEquals(result.filesAdded(), containers().size());
        try (Stream<Path> s = Files.walk(vault.resolve("data"))) {
            assertEquals(0, s.filter(p -> p.getFileName().toString().endsWith(".part")).count());
        }
    }

    // ------------------------------------------------------------------ what is on disk

    @Test
    void onDiskThereAreOnlyRandomNamesAndNothingReadable() throws IOException {
        file("Taxes 2026/return.txt", "my social security number is 123-45-6789");
        store.addPaths(ROOT, List.of(source.resolve("Taxes 2026")), null, null);

        try (Stream<Path> walk = Files.walk(vault)) {
            for (Path p : walk.filter(Files::isRegularFile).toList()) {
                String name = p.getFileName().toString();
                assertTrue(name.equals("index.etvi") || name.equals("index.etvi.bak") || name.equals("vault.lock")
                        || name.matches("[0-9a-f-]{36}\\.etvg"), "unexpected file " + p);
                String bytes = new String(Files.readAllBytes(p), StandardCharsets.ISO_8859_1);
                assertFalse(bytes.contains("Taxes"), name);
                assertFalse(bytes.contains("return.txt"), name);
                assertFalse(bytes.contains("social security"), name);
            }
        }
        for (Path c : containers()) {
            assertEquals(c.getFileName().toString().substring(0, 2), c.getParent().getFileName().toString(), "sharded by id");
        }
    }

    // ------------------------------------------------------------------ names, folders, rename

    @Test
    void createFolderAndRenameFollowTheNamingRules() throws IOException {
        VaultEntry docs = store.createFolder(ROOT, "Docs");
        ruleIo(() -> store.createFolder(ROOT, "docs"), Kind.NAME_TAKEN);
        ruleIo(() -> store.createFolder(ROOT, ""), Kind.INVALID_NAME);
        ruleIo(() -> store.createFolder(ROOT, "   "), Kind.INVALID_NAME);
        ruleIo(() -> store.createFolder(ROOT, "a/b"), Kind.INVALID_NAME);
        ruleIo(() -> store.createFolder(ROOT, "a\\b"), Kind.INVALID_NAME);
        ruleIo(() -> store.createFolder(ROOT, ".."), Kind.INVALID_NAME);
        ruleIo(() -> store.createFolder(ROOT, "."), Kind.INVALID_NAME);
        ruleIo(() -> store.createFolder(ROOT, "tab\there"), Kind.INVALID_NAME);
        ruleIo(() -> store.createFolder(ROOT, "x".repeat(256)), Kind.INVALID_NAME);
        store.createFolder(ROOT, "x".repeat(255));

        assertEquals("Docs 2", store.rename(docs.id(), "Docs 2").name());
        assertEquals("DOCS 2", store.rename(docs.id(), "DOCS 2").name(), "changing only the case of its own name is fine");
        VaultEntry other = store.createFolder(ROOT, "Other");
        ruleIo(() -> store.rename(other.id(), "docs 2"), Kind.NAME_TAKEN);
        ruleIo(() -> store.rename(UUID.randomUUID(), "x"), Kind.NOT_FOUND);
    }

    @Test
    void sameNameInDifferentFoldersIsFine() throws IOException {
        VaultEntry a = store.createFolder(ROOT, "A");
        VaultEntry b = store.createFolder(ROOT, "B");
        store.createFolder(a.id(), "same");
        store.createFolder(b.id(), "same");
        assertEquals("same", childNamed(a.id(), "same").name());
    }

    @Test
    void foldersListFirstThenByNameIgnoringCase() throws IOException {
        store.createFile(ROOT, "b.txt", new byte[0], "");
        store.createFile(ROOT, "A.txt", new byte[0], "");
        store.createFolder(ROOT, "zeta");
        store.createFolder(ROOT, "Alpha");
        assertEquals(List.of("Alpha", "zeta", "A.txt", "b.txt"), store.children(ROOT).stream().map(VaultEntry::name).toList());
    }

    @Test
    void theBreadcrumbPathListsFoldersFromTheTopDown() throws IOException {
        VaultEntry a = store.createFolder(ROOT, "A");
        VaultEntry b = store.createFolder(a.id(), "B");
        VaultEntry c = store.createFolder(b.id(), "C");
        assertEquals(List.of("A", "B", "C"), store.path(c.id()).stream().map(VaultEntry::name).toList());
        assertTrue(store.path(ROOT).isEmpty());
    }

    @Test
    void foldersCannotNestWithoutEnd() throws IOException {
        UUID parent = ROOT;
        for (int i = 0; i < VaultStore.MAX_DEPTH; i++) {
            parent = store.createFolder(parent, "d" + i).id();
        }
        UUID deepest = parent;
        ruleIo(() -> store.createFolder(deepest, "one too many"), Kind.TOO_MANY);
    }

    // ------------------------------------------------------------------ move

    @Test
    void movingChangesOnlyTheTree() throws IOException {
        VaultEntry docs = store.createFolder(ROOT, "Docs");
        VaultEntry f = store.createFile(ROOT, "a.txt", "hello".getBytes(), "text/plain");
        List<Path> before = containers();

        store.move(List.of(f.id()), docs.id());

        assertEquals(0, store.children(ROOT).stream().filter(e -> !e.isFolder()).count());
        assertEquals("hello", text(childNamed(docs.id(), "a.txt")));
        assertEquals(before, containers(), "no container was touched");
        reopen();
        assertEquals("hello", text(childNamed(childNamed(ROOT, "Docs").id(), "a.txt")));
    }

    @Test
    void aFolderCannotMoveIntoItselfOrIntoSomethingInsideItself() throws IOException {
        VaultEntry a = store.createFolder(ROOT, "A");
        VaultEntry b = store.createFolder(a.id(), "B");
        VaultEntry c = store.createFolder(b.id(), "C");
        ruleIo(() -> store.move(List.of(a.id()), a.id()), Kind.CYCLE);
        ruleIo(() -> store.move(List.of(a.id()), b.id()), Kind.CYCLE);
        ruleIo(() -> store.move(List.of(a.id()), c.id()), Kind.CYCLE);
        // Nothing moved, in memory or on disk.
        assertEquals(List.of("A", "B", "C"), store.path(c.id()).stream().map(VaultEntry::name).toList());
        // Moving it somewhere that is not inside it is fine, and the top level always is.
        store.move(List.of(c.id()), ROOT);
        assertTrue(store.path(c.id()).size() == 1);
    }

    @Test
    void movingNeedsAFolderThatExistsAndIsNotInTheTrash() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", new byte[0], "");
        VaultEntry other = store.createFile(ROOT, "b.txt", new byte[0], "");
        VaultEntry folder = store.createFolder(ROOT, "F");
        ruleIo(() -> store.move(List.of(f.id()), other.id()), Kind.NOT_A_FOLDER);
        ruleIo(() -> store.move(List.of(f.id()), UUID.randomUUID()), Kind.NOT_FOUND);
        store.trash(List.of(folder.id()));
        ruleIo(() -> store.move(List.of(f.id()), folder.id()), Kind.IN_TRASH);
        ruleIo(() -> store.move(List.of(folder.id()), ROOT), Kind.IN_TRASH);
    }

    @Test
    void aNameTakenInTheNewFolderBecomesNumbered() throws IOException {
        VaultEntry docs = store.createFolder(ROOT, "Docs");
        VaultEntry elsewhere = store.createFolder(ROOT, "Elsewhere");
        store.createFile(docs.id(), "a.txt", "inside".getBytes(), "");
        VaultEntry f = store.createFile(ROOT, "a.txt", "moving".getBytes(), "");
        VaultEntry g = store.createFile(elsewhere.id(), "A.TXT", "also".getBytes(), "");

        store.move(List.of(f.id(), g.id()), docs.id());

        assertEquals(List.of("A (2).TXT", "a (1).txt", "a.txt").stream().sorted().toList(),
                store.children(docs.id()).stream().map(VaultEntry::name).sorted().toList(),
                "the second one counts the first that arrived in the same move");
        assertEquals("inside", text(childNamed(docs.id(), "a.txt")));
        assertEquals("moving", text(childNamed(docs.id(), "a (1).txt")));
        assertEquals("also", text(childNamed(docs.id(), "A (2).TXT")));
    }

    // ------------------------------------------------------------------ copy

    @Test
    void aCopyIsIndependentOfTheOriginal() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "original".getBytes(), "text/plain");
        VaultEntry docs = store.createFolder(ROOT, "Docs");

        VaultStore.CopyResult result = store.copy(List.of(f.id()), docs.id(), null, null);

        VaultEntry copy = result.created().getFirst();
        assertNotEquals(f.id(), copy.id());
        assertNotEquals(f.contentId(), copy.contentId(), "its own container, encrypted again");
        assertEquals("original", text(childNamed(docs.id(), "a.txt")));
        store.replaceContent(f.id(), "changed".getBytes());
        assertEquals("original", text(childNamed(docs.id(), "a.txt")), "editing the original does not touch the copy");
        assertEquals(2, containers().size(), "the original has its new container, the copy keeps its own");
    }

    @Test
    void copyingAFolderCopiesEverythingInsideAndNeverPlaintextToDisk() throws IOException {
        file("proj/a.txt", "alpha");
        file("proj/sub/b.txt", "beta");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        VaultEntry target = store.createFolder(ROOT, "Target");
        List<Progress> seen = new ArrayList<>();

        store.copy(List.of(childNamed(ROOT, "proj").id()), target.id(), seen::add, null);

        VaultEntry copy = childNamed(target.id(), "proj");
        assertEquals("alpha", text(childNamed(copy.id(), "a.txt")));
        assertEquals("beta", text(childNamed(childNamed(copy.id(), "sub").id(), "b.txt")));
        assertEquals(2, seen.getLast().filesDone());
        assertEquals(0, countIn(scratch), "nothing was written to a scratch folder");
        assertEquals(4, containers().size());
    }

    @Test
    void copyingAFolderIntoItselfDoesNotCopyTheCopy() throws IOException {
        file("proj/a.txt", "alpha");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        VaultEntry proj = childNamed(ROOT, "proj");

        store.copy(List.of(proj.id()), proj.id(), null, null);

        assertEquals(2, store.children(proj.id()).size(), "a.txt and one copy of the folder");
        assertEquals(2, containers().size(), "exactly one more file than before");
    }

    @Test
    void copyingNamesTheCopyWhenTheNameIsTaken() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "x".getBytes(), "");
        store.copy(List.of(f.id()), ROOT, null, null);
        assertEquals(List.of("a (1).txt", "a.txt"), store.children(ROOT).stream().map(VaultEntry::name).toList());
    }

    // ------------------------------------------------------------------ trash

    @Test
    void deletingGoesToTheTrashAndRestoringBringsItBack() throws IOException {
        VaultEntry docs = store.createFolder(ROOT, "Docs");
        VaultEntry f = store.createFile(docs.id(), "a.txt", "keep".getBytes(), "");

        store.trash(List.of(docs.id()));

        assertTrue(store.children(ROOT).isEmpty());
        assertEquals(List.of("Docs"), store.trash().stream().map(VaultEntry::name).toList(), "only the folder you deleted is listed");
        assertEquals(1, containers().size(), "nothing is deleted from disk yet");
        ruleIo(() -> store.rename(docs.id(), "x"), Kind.IN_TRASH);

        store.restore(List.of(docs.id()));

        assertEquals("keep", text(childNamed(childNamed(ROOT, "Docs").id(), "a.txt")));
        assertTrue(store.trash().isEmpty());
        assertEquals(f.id(), childNamed(docs.id(), "a.txt").id(), "the same entry, not a copy");
    }

    @Test
    void deletingAFolderForeverTakesEverythingInsideItWithIt() throws IOException {
        VaultEntry docs = store.createFolder(ROOT, "Docs");
        VaultEntry f = store.createFile(docs.id(), "a.txt", "x".getBytes(), "");
        store.trash(List.of(f.id()));
        store.deleteForever(List.of(docs.id()));
        assertTrue(store.get(f.id()).isEmpty(), "even an item that was already in the trash");
        assertEquals(0, containers().size());
    }

    @Test
    void restoringIntoAFolderThatIsItselfInTheTrashGoesToTheTopLevel() throws IOException {
        VaultEntry docs = store.createFolder(ROOT, "Docs");
        VaultEntry f = store.createFile(docs.id(), "a.txt", "x".getBytes(), "");
        store.trash(List.of(f.id()));
        store.trash(List.of(docs.id()));
        store.restore(List.of(f.id()));
        assertEquals(List.of("a.txt"), store.children(ROOT).stream().map(VaultEntry::name).toList());
    }

    @Test
    void restoringANameThatIsTakenNumbersIt() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "old".getBytes(), "");
        store.trash(List.of(f.id()));
        store.createFile(ROOT, "a.txt", "new".getBytes(), "");
        store.restore(List.of(f.id()));
        assertEquals(List.of("a (1).txt", "a.txt"), store.children(ROOT).stream().map(VaultEntry::name).toList());
        assertEquals("old", text(childNamed(ROOT, "a (1).txt")));
    }

    @Test
    void emptyingTheTrashDeletesTheContainersForGood() throws IOException {
        VaultEntry docs = store.createFolder(ROOT, "Docs");
        store.createFile(docs.id(), "a.txt", "x".getBytes(), "");
        store.createFile(docs.id(), "b.txt", "y".getBytes(), "");
        VaultEntry keep = store.createFile(ROOT, "keep.txt", "z".getBytes(), "");
        store.trash(List.of(docs.id()));

        assertEquals(2, store.emptyTrash());

        assertEquals(1, containers().size());
        assertEquals(1, store.count());
        assertEquals("z", text(keep));
        reopen();
        assertEquals(1, store.count());
    }

    @Test
    void deletingForeverDeletesAFolderAndEverythingInIt() throws IOException {
        file("proj/a.txt", "a");
        file("proj/sub/b.txt", "b");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        assertEquals(2, store.deleteForever(List.of(childNamed(ROOT, "proj").id())));
        assertEquals(0, store.count());
        assertEquals(0, containers().size());
    }

    // ------------------------------------------------------------------ search

    @Test
    void searchFindsPartOfANameIgnoringCaseAndSkipsTheTrash() throws IOException {
        VaultEntry docs = store.createFolder(ROOT, "Docs");
        store.createFile(docs.id(), "Budget 2026.xlsx", new byte[0], "");
        VaultEntry old = store.createFile(ROOT, "old budget.txt", new byte[0], "");
        store.createFile(ROOT, "notes.txt", new byte[0], "");
        store.trash(List.of(old.id()));

        assertEquals(List.of("Budget 2026.xlsx"), store.search("BUDGET", ROOT).stream().map(VaultEntry::name).toList());
        assertEquals(1, store.search("budget", docs.id()).size());
        assertEquals(0, store.search("budget", childNamed(ROOT, "Docs").id()).size() - 1);
        assertTrue(store.search("", ROOT).isEmpty());
        assertTrue(store.search("nothing like this", ROOT).isEmpty());
    }

    @Test
    void searchWithinAFolderDoesNotFindWhatIsOutsideIt() throws IOException {
        VaultEntry a = store.createFolder(ROOT, "A");
        VaultEntry b = store.createFolder(ROOT, "B");
        store.createFile(a.id(), "report.txt", new byte[0], "");
        store.createFile(b.id(), "report.txt", new byte[0], "");
        assertEquals(1, store.search("report", a.id()).size());
        assertEquals(2, store.search("report", ROOT).size());
    }

    // ------------------------------------------------------------------ content

    @Test
    void replacingContentKeepsTheEntryAndDeletesTheOldContainer() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "v1".getBytes(), "text/plain");
        Path oldContainer = store.containerPath(f.contentId());

        VaultEntry updated = store.replaceContent(f.id(), "version two".getBytes());

        assertEquals(f.id(), updated.id());
        assertEquals("a.txt", updated.name());
        assertNotEquals(f.contentId(), updated.contentId());
        assertEquals(11, updated.size());
        assertEquals("version two", text(updated));
        assertFalse(Files.exists(oldContainer));
        assertEquals(1, containers().size());
        reopen();
        assertEquals("version two", text(childNamed(ROOT, "a.txt")));
    }

    @Test
    void replacingContentFromAFileKeepsItsModifiedTime() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "v1".getBytes(), "");
        Path edited = file("edited.txt", "from disk");
        Files.setLastModifiedTime(edited, FileTime.fromMillis(1_650_000_000_000L));
        VaultEntry updated = store.replaceContent(f.id(), edited);
        assertEquals(1_650_000_000_000L, updated.modifiedMillis());
        assertEquals(9, updated.size());
        assertEquals("from disk", text(updated));
    }

    @Test
    void anInterruptedEditLeavesTheOldContentAndTheNextOpeningAdoptsTheNewOne() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "old content".getBytes(), "");
        store.setFaults(step -> {
            if (step.equals("container-written")) {
                throw new IOException("the computer lost power");
            }
        });
        assertThrows(IOException.class, () -> store.replaceContent(f.id(), "new content".getBytes()));
        store.setFaults(step -> {
        });

        assertEquals("old content", text(childNamed(ROOT, "a.txt")), "the old content is intact");
        reopen();
        assertEquals("old content", text(childNamed(ROOT, "a.txt")));
        VaultEntry recovered = childNamed(childNamed(ROOT, VaultStore.RECOVERED).id(), "a.txt");
        assertEquals("new content", text(recovered), "the unsaved edit was not lost");
    }

    @Test
    void editingAFileThatWasDeletedMeanwhileFailsAndLeavesNothingBehind() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "x".getBytes(), "");
        store.deleteForever(List.of(f.id()));
        ruleIo(() -> store.replaceContent(f.id(), "y".getBytes()), Kind.NOT_FOUND);
        assertEquals(0, containers().size());
    }

    @Test
    void readingIsLimitedAndAFolderCannotBeRead() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.bin", new byte[5000], "");
        assertEquals(5000, store.readBytes(f.id(), 5000).length);
        assertThrows(FileCrypto.TooLargeException.class, () -> store.readBytes(f.id(), 4999));
        VaultEntry folder = store.createFolder(ROOT, "F");
        ruleIo(() -> store.readBytes(folder.id(), 10), Kind.NOT_FOUND);
    }

    @Test
    void aContainerSwappedWithAnotherIsRefusedNotReadAsTheOtherFile() throws IOException {
        VaultEntry a = store.createFile(ROOT, "a.txt", "AAAA".getBytes(), "");
        VaultEntry b = store.createFile(ROOT, "b.txt", "BBBB".getBytes(), "");
        Path pa = store.containerPath(a.contentId());
        Path pb = store.containerPath(b.contentId());
        Path tmp = work.resolve("swap");
        Files.move(pa, tmp);
        Files.move(pb, pa);
        Files.move(tmp, pb);

        VaultException e = assertThrows(VaultException.class, () -> store.readBytes(a.id(), 100));
        assertEquals(VaultException.Kind.AUTHENTICATION_FAILED, e.kind());
    }

    // ------------------------------------------------------------------ crashes and recovery

    @Test
    void aContainerWrittenBeforeTheIndexWasSavedIsAdoptedIntoRecovered() throws IOException {
        file("proj/sub/a.txt", "alpha");
        store.setFaults(step -> {
            if (step.equals("container-written")) {
                throw new IOException("power loss");
            }
        });
        VaultStore.AddResult result = store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        assertEquals(0, result.filesAdded());
        assertEquals(1, containers().size(), "the container is there");

        store.setFaults(step -> {
        });
        reopen();

        VaultEntry recovered = childNamed(ROOT, VaultStore.RECOVERED);
        VaultEntry file = childNamed(childNamed(childNamed(recovered.id(), "proj").id(), "sub").id(), "a.txt");
        assertEquals("alpha", text(file), "back under the folders it was added with");
    }

    @Test
    void anInterruptedDeleteForeverNeverLeavesABrokenEntry() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "precious".getBytes(), "");
        store.setFaults(step -> {
            if (step.equals("index-saved")) {
                throw new IOException("power loss");
            }
        });
        assertThrows(IOException.class, () -> store.deleteForever(List.of(f.id())));
        store.setFaults(step -> {
        });
        reopen();
        // The index lost the entry before the container was deleted, so the file is recovered rather than lost.
        assertEquals("precious", text(childNamed(childNamed(ROOT, VaultStore.RECOVERED).id(), "a.txt")));
    }

    @Test
    void aMissingContainerIsReportedNotHidden() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "x".getBytes(), "");
        VaultEntry g = store.createFile(ROOT, "b.txt", "y".getBytes(), "");
        Files.delete(store.containerPath(f.contentId()));
        reopen();
        assertEquals(Set.of(f.id()), store.missing());
        assertFalse(store.missing().contains(g.id()));
        ruleIo(() -> store.readBytes(f.id(), 10), Kind.NOT_FOUND);
        assertEquals(2, store.children(ROOT).size(), "it is still listed so the person can see and delete it");
    }

    @Test
    void aContainerThatIsNotOursIsLeftAlone() throws IOException {
        store.createFile(ROOT, "a.txt", "x".getBytes(), "");
        Path stray = vault.resolve("data/zz");
        Files.createDirectories(stray);
        Files.writeString(stray.resolve(UUID.randomUUID() + ".etvg"), "not a container");
        Files.writeString(stray.resolve("notes.txt"), "ignored");
        reopen();
        assertEquals(1, store.count());
        assertTrue(Files.exists(stray.resolve("notes.txt")));
    }

    @Test
    void leftoverTemporaryFilesFromAnInterruptedWriteAreRemovedAtOpening() throws IOException {
        store.createFile(ROOT, "a.txt", "x".getBytes(), "");
        Path part = Files.createTempFile(vault.resolve("data"), ".etvg-", ".part");
        Files.writeString(part, "half a file");
        reopen();
        assertFalse(Files.exists(part));
    }

    @Test
    void containersLeftDirectlyInTheFolderByTheEarlierLayoutAreMovedIntoPlace() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "from 12.0".getBytes(), "");
        store.close();
        // Put the container where 12.0 kept it and take the index away, as if this were an upgraded vault.
        Path container = store.containerPath(f.contentId());
        Files.move(container, vault.resolve(container.getFileName()));
        Files.delete(vault.resolve("index.etvi"));
        Files.deleteIfExists(vault.resolve("index.etvi.bak"));

        store = VaultStore.open(USER, key, 1, vault);

        assertTrue(Files.exists(store.containerPath(f.contentId())));
        assertEquals("from 12.0", text(childNamed(childNamed(ROOT, VaultStore.RECOVERED).id(), "a.txt")));
    }

    // ------------------------------------------------------------------ a damaged index

    @Test
    void aDamagedIndexFallsBackToThePreviousCopy() throws IOException {
        store.createFile(ROOT, "first.txt", "1".getBytes(), "");
        store.createFile(ROOT, "second.txt", "2".getBytes(), "");
        store.close();
        byte[] bad = Files.readAllBytes(vault.resolve("index.etvi"));
        bad[bad.length - 5] ^= 1;
        Files.write(vault.resolve("index.etvi"), bad);

        store = VaultStore.open(USER, key, 1, vault);

        assertTrue(store.usedBackupIndex());
        assertEquals("1", text(childNamed(ROOT, "first.txt")));
        // The newest file's entry was only in the damaged index; its container is adopted instead of lost.
        assertEquals("2", text(childNamed(childNamed(ROOT, VaultStore.RECOVERED).id(), "second.txt")));
    }

    @Test
    void ifBothCopiesAreDamagedTheVaultSaysSoAndChangesNothing() throws IOException {
        store.createFile(ROOT, "first.txt", "1".getBytes(), "");
        store.createFile(ROOT, "second.txt", "2".getBytes(), "");
        store.close();
        byte[] before = Files.readAllBytes(vault.resolve("index.etvi"));
        for (String name : new String[]{"index.etvi", "index.etvi.bak"}) {
            byte[] bad = Files.readAllBytes(vault.resolve(name));
            bad[20] ^= 1;
            Files.write(vault.resolve(name), bad);
        }
        before[20] ^= 1;

        StoreException e = assertThrows(StoreException.class, () -> VaultStore.open(USER, key, 1, vault));
        assertEquals(Kind.INDEX_DAMAGED, e.kind());
        assertInstanceOf(VaultException.class, e.getCause());
        assertArrayEquals(before, Files.readAllBytes(vault.resolve("index.etvi")), "nothing was overwritten");
        assertEquals(2, containers().size());
    }

    @Test
    void rebuildingAdoptsEveryContainerAndKeepsTheDamagedFiles() throws IOException {
        file("proj/a.txt", "alpha");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        store.close();
        for (String name : new String[]{"index.etvi", "index.etvi.bak"}) {
            if (Files.exists(vault.resolve(name))) {
                byte[] bad = Files.readAllBytes(vault.resolve(name));
                bad[20] ^= 1;
                Files.write(vault.resolve(name), bad);
            }
        }

        store = VaultStore.openRebuilding(USER, key, 1, vault);

        VaultEntry file = childNamed(childNamed(childNamed(ROOT, VaultStore.RECOVERED).id(), "proj").id(), "a.txt");
        assertEquals("alpha", text(file));
        try (Stream<Path> s = Files.list(vault)) {
            assertTrue(s.anyMatch(p -> p.getFileName().toString().startsWith("index.etvi.damaged-")), "the damaged index was set aside");
        }
    }

    @Test
    void aWrongKeyOpensNothingAndChangesNothing() throws IOException {
        store.createFile(ROOT, "a.txt", "x".getBytes(), "");
        store.close();
        byte[] before = Files.readAllBytes(vault.resolve("index.etvi"));
        try (VaultKey other = VaultKey.generate()) {
            StoreException e = assertThrows(StoreException.class, () -> VaultStore.open(USER, other, 1, vault));
            assertEquals(Kind.INDEX_DAMAGED, e.kind());
            assertEquals(VaultException.Kind.AUTHENTICATION_FAILED, ((VaultException) e.getCause()).kind());
        }
        assertArrayEquals(before, Files.readAllBytes(vault.resolve("index.etvi")));
    }

    @Test
    void rebuildingWithTheWrongKeyLosesNothing() throws IOException {
        file("proj/a.txt", "alpha");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        store.close();
        try (VaultKey other = VaultKey.generate()) {
            VaultStore wrong = VaultStore.openRebuilding(USER, other, 1, vault);
            wrong.close();
        }
        // The real index was set aside, not overwritten, so the right key can still be used with it.
        Path saved;
        try (Stream<Path> s = Files.list(vault)) {
            saved = s.filter(p -> p.getFileName().toString().startsWith("index.etvi.damaged-")).findFirst().orElseThrow();
        }
        Files.deleteIfExists(vault.resolve("index.etvi"));
        Files.deleteIfExists(vault.resolve("index.etvi.bak"));
        Files.move(saved, vault.resolve("index.etvi"));
        store = VaultStore.open(USER, key, 1, vault);
        assertEquals("alpha", text(childNamed(childNamed(ROOT, "proj").id(), "a.txt")));
    }

    @Test
    void anotherAccountCannotOpenThisIndex() throws IOException {
        store.createFile(ROOT, "a.txt", "x".getBytes(), "");
        store.close();
        assertThrows(StoreException.class, () -> VaultStore.open(UUID.randomUUID(), key, 1, vault));
    }

    // ------------------------------------------------------------------ hostile index content

    private void writeIndex(List<VaultEntry> entries, long revision) throws IOException {
        Files.write(vault.resolve("index.etvi"), VaultIndex.seal(USER, key, 1, revision, entries));
        Files.deleteIfExists(vault.resolve("index.etvi.bak"));
    }

    @Test
    void anIndexWithImpossibleParentsAndLoopsIsRepairedNotTrusted() throws IOException {
        VaultEntry real = store.createFile(ROOT, "real.txt", "x".getBytes(), "");
        store.close();
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        UUID dangling = UUID.randomUUID();
        writeIndex(List.of(
                real,
                VaultEntry.folder(a, b, "loop A", 1),
                VaultEntry.folder(b, a, "loop B", 1),
                VaultEntry.file(dangling, UUID.randomUUID(), "orphan.txt", real.contentId(), 1, 1, ""),
                VaultEntry.file(UUID.randomUUID(), real.id(), "inside a file.txt", real.contentId(), 1, 1, "")), 5);

        store = VaultStore.open(USER, key, 1, vault);

        // Everything is reachable from the top level.
        assertEquals(5, store.count());
        for (String name : List.of("loop A", "loop B", "orphan.txt", "inside a file.txt")) {
            assertEquals(ROOT, store.search(name, ROOT).getFirst().parentId(), name);
        }
        reopen();
        assertEquals(5, store.children(ROOT).size());
    }

    @Test
    void namesThatCouldEscapeAreRepairedAndCannotLeaveTheRestoreFolder() throws IOException {
        VaultEntry real = store.createFile(ROOT, "real.txt", "payload".getBytes(), "");
        store.close();
        writeIndex(List.of(
                VaultEntry.file(real.id(), ROOT, "../../evil.txt", real.contentId(), 7, 1, ""),
                VaultEntry.folder(UUID.randomUUID(), ROOT, "a/b", 1),
                VaultEntry.folder(UUID.randomUUID(), ROOT, "..", 1)), 5);

        store = VaultStore.open(USER, key, 1, vault);

        for (VaultEntry e : store.children(ROOT)) {
            assertTrue(VaultStore.isValidName(e.name()), e.name());
        }
        store.decrypt(store.children(ROOT).stream().map(VaultEntry::id).toList(), out, scratch, null, null);
        assertFalse(Files.exists(work.resolve("evil.txt")));
        try (Stream<Path> walk = Files.walk(work)) {
            for (Path p : walk.filter(Files::isRegularFile).filter(p -> p.getFileName().toString().contains("evil")).toList()) {
                assertTrue(p.startsWith(out) || p.startsWith(vault), "outside the folders it was meant for: " + p);
            }
        }
    }

    @Test
    void twoItemsWithTheSameNameInOneFolderAreSeparated() throws IOException {
        VaultEntry real = store.createFile(ROOT, "a.txt", "x".getBytes(), "");
        store.close();
        writeIndex(List.of(real, VaultEntry.file(UUID.randomUUID(), ROOT, "A.TXT", real.contentId(), 1, 1, "")), 5);
        store = VaultStore.open(USER, key, 1, vault);
        assertEquals(2, store.children(ROOT).size());
        assertEquals(2, store.children(ROOT).stream().map(e -> e.name().toLowerCase()).distinct().count());
    }

    // ------------------------------------------------------------------ one writer

    @Test
    void theVaultOpensInOnePlaceAtATime() throws IOException {
        StoreException e = assertThrows(StoreException.class, () -> VaultStore.open(USER, key, 1, vault));
        assertEquals(Kind.LOCKED, e.kind());
        store.close();
        store.close();
        store = VaultStore.open(USER, key, 1, vault);
        assertEquals(0, store.count());
    }

    // ------------------------------------------------------------------ decrypting several items

    @Test
    void decryptingAFolderAndFilesTogetherRestoresTheStructure() throws IOException {
        file("proj/a.txt", "alpha");
        file("proj/sub/b.txt", "beta");
        file("proj/empty/.keep", "");
        Files.delete(source.resolve("proj/empty/.keep"));
        file("loose.txt", "loose");
        Files.setLastModifiedTime(source.resolve("proj/a.txt"), FileTime.fromMillis(1_600_000_000_000L));
        store.addPaths(ROOT, List.of(source.resolve("proj"), source.resolve("loose.txt")), null, null);
        List<UUID> picked = store.children(ROOT).stream().map(VaultEntry::id).toList();

        VaultStore.DecryptResult result = store.decrypt(picked, out, scratch, null, null);

        assertEquals(3, result.filesDecrypted());
        assertTrue(result.problems().isEmpty(), result.problems().toString());
        assertEquals("alpha", Files.readString(out.resolve("proj/a.txt")));
        assertEquals("beta", Files.readString(out.resolve("proj/sub/b.txt")));
        assertEquals("loose", Files.readString(out.resolve("loose.txt")));
        assertTrue(Files.isDirectory(out.resolve("proj/empty")));
        assertEquals(1_600_000_000_000L, Files.getLastModifiedTime(out.resolve("proj/a.txt")).toMillis());
        assertEquals(0, countIn(scratch), "no plaintext is left in the scratch folder");
    }

    @Test
    void decryptingSeveralChosenFilesFromDifferentFolders() throws IOException {
        file("one/a.txt", "A");
        file("two/b.txt", "B");
        store.addPaths(ROOT, List.of(source.resolve("one"), source.resolve("two")), null, null);
        VaultEntry a = childNamed(childNamed(ROOT, "one").id(), "a.txt");
        VaultEntry b = childNamed(childNamed(ROOT, "two").id(), "b.txt");

        VaultStore.DecryptResult result = store.decrypt(List.of(a.id(), b.id()), out, scratch, null, null);

        assertEquals(2, result.filesDecrypted());
        assertEquals("A", Files.readString(out.resolve("a.txt")));
        assertEquals("B", Files.readString(out.resolve("b.txt")), "chosen files land directly in the target");
    }

    @Test
    void decryptingNeverOverwritesAndMergesIntoAnExistingFolder() throws IOException {
        file("proj/a.txt", "from the vault");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        Files.createDirectories(out.resolve("proj"));
        Files.writeString(out.resolve("proj/a.txt"), "already here");

        store.decrypt(List.of(childNamed(ROOT, "proj").id()), out, scratch, null, null);

        assertEquals("already here", Files.readString(out.resolve("proj/a.txt")));
        assertEquals("from the vault", Files.readString(out.resolve("proj/a (1).txt")));
    }

    @Test
    void decryptingLeavesOutWhatIsInTheTrash() throws IOException {
        file("proj/keep.txt", "keep");
        file("proj/gone.txt", "gone");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        VaultEntry proj = childNamed(ROOT, "proj");
        store.trash(List.of(childNamed(proj.id(), "gone.txt").id()));

        store.decrypt(List.of(proj.id()), out, scratch, null, null);

        assertTrue(Files.exists(out.resolve("proj/keep.txt")));
        assertFalse(Files.exists(out.resolve("proj/gone.txt")));
    }

    @Test
    void decryptingFromTheTrashWorksWhenYouPickTheTrashedFolder() throws IOException {
        file("proj/a.txt", "alpha");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        VaultEntry proj = childNamed(ROOT, "proj");
        store.trash(List.of(proj.id()));
        store.decrypt(List.of(proj.id()), out, scratch, null, null);
        assertEquals("alpha", Files.readString(out.resolve("proj/a.txt")));
    }

    @Test
    void namesAreCleanedForTheFileSystem() throws IOException {
        VaultEntry folder = store.createFolder(ROOT, "q3|data");
        store.createFile(folder.id(), "report: final?.txt", "x".getBytes(), "");
        store.decrypt(List.of(folder.id()), out, scratch, null, null);
        assertEquals("x", Files.readString(out.resolve("q3_data/report_ final_.txt")));
    }

    @Test
    void decryptProgressCountsFilesAndBytes() throws IOException {
        file("proj/a.txt", "a".repeat(1000));
        file("proj/b.txt", "b".repeat(4000));
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        List<Progress> seen = new ArrayList<>();

        store.decrypt(List.of(childNamed(ROOT, "proj").id()), out, scratch, seen::add, null);

        assertEquals(2, seen.getFirst().filesTotal());
        assertEquals(5000, seen.getFirst().bytesTotal());
        assertEquals(2, seen.getLast().filesDone());
        assertEquals(5000, seen.getLast().bytesDone());
    }

    @Test
    void aDamagedFileIsReportedAndTheOthersAreStillDecrypted() throws IOException {
        file("proj/good.txt", "good");
        file("proj/bad.txt", "x".repeat(3 * 1024 * 1024));
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        VaultEntry proj = childNamed(ROOT, "proj");
        VaultEntry bad = childNamed(proj.id(), "bad.txt");
        Path container = store.containerPath(bad.contentId());
        byte[] bytes = Files.readAllBytes(container);
        bytes[bytes.length - 3] ^= 1;
        Files.write(container, bytes);

        VaultStore.DecryptResult result = store.decrypt(List.of(proj.id()), out, scratch, null, null);

        assertEquals(1, result.filesDecrypted());
        assertEquals(1, result.problems().size());
        assertTrue(result.problems().getFirst().contains("bad.txt"));
        assertEquals("good", Files.readString(out.resolve("proj/good.txt")));
        assertFalse(Files.exists(out.resolve("proj/bad.txt")), "no unverified plaintext reaches the target");
        assertEquals(0, countIn(scratch));
    }

    @Test
    void cancelingADecryptStopsCleanlyWithNoHalfFile() throws IOException {
        for (int i = 0; i < 8; i++) {
            file("proj/f" + i + ".bin", "z".repeat(200_000));
        }
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        AtomicInteger done = new AtomicInteger();

        VaultStore.DecryptResult result = store.decrypt(List.of(childNamed(ROOT, "proj").id()), out, scratch,
                p -> done.set((int) p.filesDone()), () -> done.get() >= 2);

        assertTrue(result.canceled());
        assertTrue(result.filesDecrypted() >= 2 && result.filesDecrypted() < 8);
        try (Stream<Path> walk = Files.walk(out)) {
            assertEquals(result.filesDecrypted(), walk.filter(Files::isRegularFile).count());
        }
        assertEquals(0, countIn(scratch));
    }

    @Test
    void aMissingContainerIsReportedWhenDecrypting() throws IOException {
        VaultEntry f = store.createFile(ROOT, "a.txt", "x".getBytes(), "");
        Files.delete(store.containerPath(f.contentId()));
        VaultStore.DecryptResult result = store.decrypt(List.of(f.id()), out, scratch, null, null);
        assertEquals(0, result.filesDecrypted());
        assertTrue(result.problems().getFirst().contains("missing"));
    }

    // ------------------------------------------------------------------ files that already exist where we decrypt

    @Test
    void existingFilesInTheTargetAreReportedBeforeAnythingIsWritten() throws IOException {
        file("proj/a.txt", "from the vault");
        file("proj/b.txt", "also from the vault");
        file("proj/sub/c.txt", "deep");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        Files.createDirectories(out.resolve("proj/sub"));
        Files.writeString(out.resolve("proj/a.txt"), "already here");
        Files.writeString(out.resolve("proj/sub/c.txt"), "already here too");
        List<UUID> picked = List.of(childNamed(ROOT, "proj").id());

        List<Path> existing = store.existingTargets(picked, out);

        assertEquals(List.of(out.resolve("proj/a.txt"), out.resolve("proj/sub/c.txt")).stream().sorted().toList(),
                existing.stream().sorted().toList(), "only the files that would collide, folders merge");
        assertEquals("already here", Files.readString(out.resolve("proj/a.txt")), "nothing was touched by asking");
        assertFalse(Files.exists(out.resolve("proj/b.txt")));
        assertEquals(List.of(), store.existingTargets(picked, work.resolve("empty-target")));
    }

    @Test
    void overwriteReplacesTheExistingFilesAndAddsNoNumbers() throws IOException {
        file("proj/a.txt", "new content");
        store.addPaths(ROOT, List.of(source.resolve("proj")), null, null);
        Files.createDirectories(out.resolve("proj"));
        Files.writeString(out.resolve("proj/a.txt"), "old content that is longer than the new one");

        VaultStore.DecryptResult result = store.decrypt(List.of(childNamed(ROOT, "proj").id()), out, scratch,
                VaultStore.ConflictMode.OVERWRITE, null, null);

        assertEquals(1, result.filesDecrypted());
        assertTrue(result.problems().isEmpty());
        assertEquals("new content", Files.readString(out.resolve("proj/a.txt")));
        assertEquals(List.of("a.txt"), Files.list(out.resolve("proj")).map(p -> p.getFileName().toString()).toList(),
                "no a (1).txt");
        assertEquals(0, countIn(scratch));
    }

    @Test
    void keepBothIsTheDefaultAndLeavesTheExistingFileAlone() throws IOException {
        file("a.txt", "from the vault");
        store.addPaths(ROOT, List.of(source.resolve("a.txt")), null, null);
        Files.writeString(out.resolve("a.txt"), "already here");
        store.decrypt(List.of(childNamed(ROOT, "a.txt").id()), out, scratch, null, null);
        assertEquals("already here", Files.readString(out.resolve("a.txt")));
        assertEquals("from the vault", Files.readString(out.resolve("a (1).txt")));
    }

    @Test
    void overwriteNeverReplacesAFolderWithAFile() throws IOException {
        file("a.txt", "from the vault");
        store.addPaths(ROOT, List.of(source.resolve("a.txt")), null, null);
        Files.createDirectories(out.resolve("a.txt"));
        Files.writeString(out.resolve("a.txt/keep.txt"), "inside the folder in the way");

        VaultStore.DecryptResult result = store.decrypt(List.of(childNamed(ROOT, "a.txt").id()), out, scratch,
                VaultStore.ConflictMode.OVERWRITE, null, null);

        assertEquals(0, result.filesDecrypted());
        assertEquals(1, result.problems().size());
        assertTrue(result.problems().getFirst().contains("a.txt"));
        assertEquals("inside the folder in the way", Files.readString(out.resolve("a.txt/keep.txt")));
    }

    @Test
    void overwriteStillKeepsTwoSelectedFilesThatShareANameApart() throws IOException {
        file("one/same.txt", "first");
        file("two/same.txt", "second");
        store.addPaths(ROOT, List.of(source.resolve("one"), source.resolve("two")), null, null);
        VaultEntry a = childNamed(childNamed(ROOT, "one").id(), "same.txt");
        VaultEntry b = childNamed(childNamed(ROOT, "two").id(), "same.txt");

        store.decrypt(List.of(a.id(), b.id()), out, scratch, VaultStore.ConflictMode.OVERWRITE, null, null);

        assertEquals("first", Files.readString(out.resolve("same.txt")));
        assertEquals("second", Files.readString(out.resolve("same (1).txt")), "one selection never overwrites itself");
    }

    @Test
    void aDamagedFileLeavesTheExistingOneInPlaceEvenWhenOverwriting() throws IOException {
        file("a.bin", "x".repeat(3 * 1024 * 1024));
        store.addPaths(ROOT, List.of(source.resolve("a.bin")), null, null);
        VaultEntry a = childNamed(ROOT, "a.bin");
        Path container = store.containerPath(a.contentId());
        byte[] bytes = Files.readAllBytes(container);
        bytes[bytes.length - 3] ^= 1;
        Files.write(container, bytes);
        Files.writeString(out.resolve("a.bin"), "the good existing file");

        VaultStore.DecryptResult result = store.decrypt(List.of(a.id()), out, scratch, VaultStore.ConflictMode.OVERWRITE, null, null);

        assertEquals(1, result.problems().size());
        assertEquals("the good existing file", Files.readString(out.resolve("a.bin")), "replaced only after verifying");
        assertEquals(0, countIn(scratch));
    }

    // ------------------------------------------------------------------ at the same time

    @Test
    void listingWhileAddingNeverSeesAHalfStateOrFails() throws Exception {
        for (int i = 0; i < 60; i++) {
            file("many/f" + i + ".txt", "content " + i);
        }
        AtomicInteger failures = new AtomicInteger();
        Thread lister = new Thread(() -> {
            try {
                for (int i = 0; i < 400; i++) {
                    store.children(ROOT);
                    store.search("f", ROOT);
                    store.count();
                }
            } catch (RuntimeException e) {
                failures.incrementAndGet();
            }
        });
        lister.start();
        store.addPaths(ROOT, List.of(source.resolve("many")), null, null);
        lister.join();
        assertEquals(0, failures.get());
        assertEquals(60, store.children(childNamed(ROOT, "many").id()).size());
        reopen();
        assertEquals(61, store.count());
    }

    // ------------------------------------------------------------------ the index revision

    @Test
    void everyChangeIsSavedAndTheRevisionRises() throws IOException {
        long start = store.revision();
        store.createFolder(ROOT, "A");
        assertEquals(start + 1, store.revision());
        store.createFolder(ROOT, "B");
        assertEquals(start + 2, store.revision());
        reopen();
        assertEquals(start + 2, store.revision());
        assertEquals(2, store.count());
    }

    @Test
    void aFailedSaveLeavesTheTreeAsItWas() throws IOException {
        VaultEntry a = store.createFolder(ROOT, "A");
        // A directory where the temporary index file goes makes every save fail.
        Files.createDirectories(vault.resolve("index.etvi.tmp"));
        ruleOrIo(() -> store.createFolder(ROOT, "B"));
        ruleOrIo(() -> store.rename(a.id(), "Renamed"));
        ruleOrIo(() -> store.trash(List.of(a.id())));
        assertEquals(List.of("A"), store.children(ROOT).stream().map(VaultEntry::name).toList());
        assertEquals(1, store.count());
    }

    private static void ruleOrIo(Throwing action) {
        assertThrows(IOException.class, action::run);
    }

    @Test
    void sizesAndTypesAreRecordedForListing() throws IOException {
        file("pic.png", "not really a png");
        store.addPaths(ROOT, List.of(source.resolve("pic.png")), null, null);
        VaultEntry e = childNamed(ROOT, "pic.png");
        assertEquals(16, e.size());
        assertFalse(e.isFolder());
        assertNotEquals(VaultEntry.NONE, e.contentId());
        assertTrue(Collections.disjoint(Set.of(e.id()), Set.of(e.contentId())), "the entry id and the container id are different");
        assertEquals(Arrays.asList("pic.png"), store.children(ROOT).stream().map(VaultEntry::name).collect(Collectors.toList()));
        assertInstanceOf(VaultEntry.class, e);
    }
}
