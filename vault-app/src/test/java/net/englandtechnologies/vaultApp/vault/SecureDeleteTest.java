package net.englandtechnologies.vaultApp.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Overwrite-then-delete, and the rule that deleting originals can never touch the vault.
 */
class SecureDeleteTest {

    private static boolean posix() {
        return java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    @Test
    void aFileIsOverwrittenBeforeItIsDeleted(@TempDir Path dir) throws IOException {
        org.junit.jupiter.api.Assumptions.assumeTrue(posix());
        Path file = dir.resolve("secret.txt");
        String secret = "the secret that must not stay readable ".repeat(2000);
        Files.writeString(file, secret);
        // A second name for the same bytes keeps them reachable after the delete, so we can see what was left in them.
        Path alias = dir.resolve("alias");
        Files.createLink(alias, file);

        assertTrue(SecureDelete.overwriteAndDelete(file));

        assertFalse(Files.exists(file));
        byte[] left = Files.readAllBytes(alias);
        assertEquals(secret.length(), left.length, "the length was kept while overwriting");
        assertFalse(new String(left, StandardCharsets.ISO_8859_1).contains("secret that must not stay"));
    }

    @Test
    void aMissingFileOrAFolderIsNotAFileDelete(@TempDir Path dir) throws IOException {
        assertFalse(SecureDelete.overwriteAndDelete(dir.resolve("nothing")));
        Files.createDirectories(dir.resolve("folder"));
        assertFalse(SecureDelete.overwriteAndDelete(dir.resolve("folder")));
        assertTrue(Files.exists(dir.resolve("folder")));
    }

    @Test
    void aTreeIsEmptiedAndRemoved(@TempDir Path dir) throws IOException {
        Files.createDirectories(dir.resolve("t/a/b"));
        Files.writeString(dir.resolve("t/x.txt"), "x");
        Files.writeString(dir.resolve("t/a/y.txt"), "y");
        Files.writeString(dir.resolve("t/a/b/z.txt"), "z");
        assertTrue(SecureDelete.deleteTree(dir.resolve("t")));
        assertFalse(Files.exists(dir.resolve("t")));
        assertTrue(SecureDelete.deleteTree(dir.resolve("t")), "nothing there is also fine");
    }

    @Test
    void linksAreRemovedNeverFollowed(@TempDir Path dir) throws IOException {
        org.junit.jupiter.api.Assumptions.assumeTrue(posix());
        Path outside = dir.resolve("outside.txt");
        Files.writeString(outside, "must survive");
        Files.createDirectories(dir.resolve("t"));
        Files.createSymbolicLink(dir.resolve("t/link"), outside);
        Files.createSymbolicLink(dir.resolve("t/dirlink"), dir);
        assertTrue(SecureDelete.deleteTree(dir.resolve("t")));
        assertEquals("must survive", Files.readString(outside));
    }

    @Test
    void originalsAreDeletedAndCounted(@TempDir Path dir) throws IOException {
        Files.createDirectories(dir.resolve("photos/2026"));
        Files.writeString(dir.resolve("photos/a.jpg"), "a");
        Files.writeString(dir.resolve("photos/2026/b.jpg"), "b");
        Files.writeString(dir.resolve("one.txt"), "1");
        Path vault = Files.createDirectories(dir.resolve("vault"));

        SecureDelete.Result result = SecureDelete.deleteOriginals(List.of(dir.resolve("photos"), dir.resolve("one.txt")), List.of(vault));

        assertEquals(3, result.deleted());
        assertTrue(result.failed().isEmpty() && result.refused().isEmpty());
        assertFalse(Files.exists(dir.resolve("photos")));
        assertTrue(Files.exists(vault));
    }

    @Test
    void anythingInsideOrContainingTheVaultIsRefused(@TempDir Path dir) throws IOException {
        Path home = Files.createDirectories(dir.resolve("home"));
        Path vault = Files.createDirectories(home.resolve("EnglandTechnologies/vault"));
        Path scratch = Files.createDirectories(home.resolve("scratch"));
        Files.writeString(vault.resolve("index.etvi"), "index");
        Files.writeString(scratch.resolve("f"), "f");
        Files.writeString(home.resolve("doc.txt"), "doc");

        // Choosing the home folder would delete the vault inside it. Choosing something inside the vault is no better.
        SecureDelete.Result result = SecureDelete.deleteOriginals(List.of(home, vault.resolve("index.etvi"), scratch),
                List.of(vault, scratch));

        assertEquals(0, result.deleted());
        assertEquals(3, result.refused().size());
        assertTrue(Files.exists(vault.resolve("index.etvi")));
        assertTrue(Files.exists(home.resolve("doc.txt")));
        assertTrue(Files.exists(scratch.resolve("f")));
    }

    @Test
    void linksAndMissingThingsAreRefusedNotFollowed(@TempDir Path dir) throws IOException {
        org.junit.jupiter.api.Assumptions.assumeTrue(posix());
        Path real = dir.resolve("real.txt");
        Files.writeString(real, "keep");
        Files.createSymbolicLink(dir.resolve("link.txt"), real);
        SecureDelete.Result result = SecureDelete.deleteOriginals(List.of(dir.resolve("link.txt"), dir.resolve("gone.txt")), List.of());
        assertEquals(0, result.deleted());
        assertEquals(2, result.refused().size());
        assertEquals("keep", Files.readString(real));
    }
}
