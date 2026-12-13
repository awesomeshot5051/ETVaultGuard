package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.vaultApp.ui.vault.Format;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * What the Encrypt button hands to the store, and how the window words sizes and progress.
 */
class PathSelectionAndFormatTest {

    @Test
    void aFileInsideAChosenFolderIsNotAddedTwice(@TempDir Path dir) throws IOException {
        Path folder = Files.createDirectories(dir.resolve("photos"));
        Path inside = Files.writeString(folder.resolve("a.jpg"), "a");
        Path outside = Files.writeString(dir.resolve("note.txt"), "n");
        assertEquals(List.of(folder, outside), PathSelection.withoutNested(List.of(folder, inside, outside)));
        assertEquals(List.of(outside, folder), PathSelection.withoutNested(List.of(inside, outside, folder)),
                "the nested one goes whatever the order, and the rest keep the order given");
    }

    @Test
    void deeplyNestedAndRepeatedChoicesCollapse(@TempDir Path dir) throws IOException {
        Path a = Files.createDirectories(dir.resolve("a"));
        Path ab = Files.createDirectories(a.resolve("b"));
        Path abc = Files.writeString(ab.resolve("c.txt"), "c");
        assertEquals(List.of(a), PathSelection.withoutNested(List.of(abc, ab, a, a)));
    }

    @Test
    void foldersWithTheSameStartOfNameAreNotNested(@TempDir Path dir) throws IOException {
        Path photos = Files.createDirectories(dir.resolve("photos"));
        Path photos2 = Files.createDirectories(dir.resolve("photos2"));
        assertEquals(List.of(photos, photos2), PathSelection.withoutNested(List.of(photos, photos2)),
                "\"photos2\" is not inside \"photos\"");
    }

    @Test
    void anEmptyChoiceStaysEmpty() {
        assertEquals(List.of(), PathSelection.withoutNested(List.of()));
    }

    @Test
    void sizesAreShownForPeople() {
        assertEquals("0 B", Format.size(0));
        assertEquals("1023 B", Format.size(1023));
        assertEquals("1.0 KB", Format.size(1024));
        assertEquals("1.5 MB", Format.size(1_572_864));
        assertEquals("2.0 GB", Format.size(2L * 1024 * 1024 * 1024));
        assertEquals("1.0 TB", Format.size(1024L * 1024 * 1024 * 1024));
    }

    @Test
    void theProgressLineSaysHowManyFilesAreDone() {
        assertEquals("Encrypting 12 of 340 files (1.2 GB of 4.5 GB)",
                Format.progress("Encrypting", 12, 340, (long) (1.2 * 1024 * 1024 * 1024), (long) (4.5 * 1024 * 1024 * 1024)));
        assertEquals("Decrypting 1 of 1 file (5.0 KB of 5.0 KB)", Format.progress("Decrypting", 1, 1, 5120, 5120));
        assertEquals("Encrypting 0 of 3 files", Format.progress("Encrypting", 0, 3, 0, 0), "no byte total, say only files");
    }

    @Test
    void theBarFollowsBytesWhenThereAreAnyAndFilesOtherwise() {
        assertEquals(0.5, Format.fraction(1, 10, 50, 100), 1e-9, "one big file moves the bar even though files are 1 of 10");
        assertEquals(0.25, Format.fraction(1, 4, 0, 0), 1e-9);
        assertEquals(1.0, Format.fraction(5, 5, 200, 100), 1e-9, "never past full");
        assertEquals(0.0, Format.fraction(0, 0, 0, 0), 1e-9);
    }

    @Test
    void aMissingTimeIsBlank() {
        assertEquals("", Format.time(0));
    }
}
