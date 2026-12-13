package net.englandtechnologies.vaultApp.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The move from the 12.0 layout into the one data folder: it moves, it never overwrites, it ignores strangers,
 * and the second run changes nothing.
 */
class DataMigrationTest {

    private static final String ID = "0342d376-16f5-4cfb-8c0f-33c366821c84";

    @Test
    void theSlotCopyAndTheChosenFolderMoveIntoTheAccountsFolder(@TempDir Path app) throws IOException {
        Files.createDirectories(app.resolve("vault"));
        Files.writeString(app.resolve("vault").resolve(ID + ".json"), "{\"slots\":1}");
        Files.writeString(app.resolve("vault").resolve(ID + ".folder"), "/somewhere");

        assertEquals(2, DataMigration.run(app));

        assertEquals("{\"slots\":1}", Files.readString(app.resolve("users").resolve(ID).resolve("slots.json")));
        assertEquals("/somewhere", Files.readString(app.resolve("users").resolve(ID).resolve("vault-location.txt")));
        assertFalse(Files.exists(app.resolve("vault")), "the empty old folder is removed");
    }

    @Test
    void theSecondRunChangesNothing(@TempDir Path app) throws IOException {
        Files.createDirectories(app.resolve("vault"));
        Files.writeString(app.resolve("vault").resolve(ID + ".json"), "x");
        assertEquals(1, DataMigration.run(app));
        assertEquals(0, DataMigration.run(app));
        assertTrue(Files.exists(app.resolve("users").resolve(ID).resolve("slots.json")));
    }

    @Test
    void nothingIsOverwrittenAndStrangersAreLeftAlone(@TempDir Path app) throws IOException {
        Files.createDirectories(app.resolve("vault"));
        Files.writeString(app.resolve("vault").resolve(ID + ".json"), "old copy");
        Files.createDirectories(app.resolve("users").resolve(ID));
        Files.writeString(app.resolve("users").resolve(ID).resolve("slots.json"), "newer copy");
        Files.writeString(app.resolve("vault").resolve("notes.txt"), "not ours");
        Files.writeString(app.resolve("vault").resolve("../../escape.json".replace("/", "_")), "odd name");

        assertEquals(0, DataMigration.run(app));

        assertEquals("newer copy", Files.readString(app.resolve("users").resolve(ID).resolve("slots.json")));
        assertEquals("old copy", Files.readString(app.resolve("vault").resolve(ID + ".json")), "kept, not lost");
        assertTrue(Files.exists(app.resolve("vault").resolve("notes.txt")));
    }

    @Test
    void noOldFolderMeansNothingToDo(@TempDir Path app) {
        assertEquals(0, DataMigration.run(app));
    }

    @Test
    void the12_0VaultFilesMoveIntoTheAccountsVaultFolder(@TempDir Path app, @TempDir Path home) throws IOException {
        Path old = home.resolve("ETVaultGuard Vault");
        Files.createDirectories(old.resolve(ID));
        String container = "9d3c1f60-7a19-4a3e-a0a6-1f5a4b0f2c11.etvg";
        Files.writeString(old.resolve(ID).resolve(container), "pretend container");
        Files.writeString(old.resolve(ID).resolve("notes.txt"), "not a container");

        assertEquals(1, DataMigration.run(app, old));

        assertEquals("pretend container", Files.readString(app.resolve("users").resolve(ID).resolve("vault").resolve(container)));
        assertTrue(Files.exists(old.resolve(ID).resolve("notes.txt")), "other files are left where they are");
        assertEquals(0, DataMigration.run(app, old), "the second run changes nothing");
    }

    @Test
    void aFolderThatIsNotAnAccountIdIsNeverTouched(@TempDir Path app, @TempDir Path home) throws IOException {
        Path old = home.resolve("ETVaultGuard Vault");
        Files.createDirectories(old.resolve("my own stuff"));
        Files.writeString(old.resolve("my own stuff").resolve("9d3c1f60-7a19-4a3e-a0a6-1f5a4b0f2c11.etvg"), "mine");
        assertEquals(0, DataMigration.run(app, old));
        assertTrue(Files.exists(old.resolve("my own stuff").resolve("9d3c1f60-7a19-4a3e-a0a6-1f5a4b0f2c11.etvg")));
    }

    @Test
    void anExistingFileInTheNewPlaceIsNeverOverwritten(@TempDir Path app, @TempDir Path home) throws IOException {
        Path old = home.resolve("ETVaultGuard Vault");
        String container = "9d3c1f60-7a19-4a3e-a0a6-1f5a4b0f2c11.etvg";
        Files.createDirectories(old.resolve(ID));
        Files.writeString(old.resolve(ID).resolve(container), "old");
        Path vault = app.resolve("users").resolve(ID).resolve("vault");
        Files.createDirectories(vault);
        Files.writeString(vault.resolve(container), "new");
        assertEquals(0, DataMigration.run(app, old));
        assertEquals("new", Files.readString(vault.resolve(container)));
        assertEquals("old", Files.readString(old.resolve(ID).resolve(container)));
    }

    @Test
    void anInterruptedCopyLeavesNoShortFileUnderTheFinalName(@TempDir Path dir) throws IOException {
        Path source = dir.resolve("a.etvg");
        Path destination = dir.resolve("out").resolve("a.etvg");
        Files.createDirectories(destination.getParent());
        Files.write(source, new byte[100_000]);
        // What a crash during a copy between two drives used to leave behind under the final name.
        Files.write(destination.resolveSibling("a.etvg.part"), new byte[10]);

        DataMigration.moveWithoutTearing(source, destination);

        assertEquals(100_000, Files.size(destination));
        assertFalse(Files.exists(source));
        assertFalse(Files.exists(destination.resolveSibling("a.etvg.part")), "the temporary file is gone");
    }
}
