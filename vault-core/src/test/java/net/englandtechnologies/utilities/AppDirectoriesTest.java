package net.englandtechnologies.utilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Where the program keeps its data. The environment variable cannot be set from a test, so it is covered by
 * reading the same code path through the property; the default is checked against the real home folder.
 */
class AppDirectoriesTest {

    private String saved;

    @BeforeEach
    void remember() {
        saved = System.getProperty(AppDirectories.PROPERTY);
        System.clearProperty(AppDirectories.PROPERTY);
    }

    @AfterEach
    void restore() {
        if (saved == null) {
            System.clearProperty(AppDirectories.PROPERTY);
        } else {
            System.setProperty(AppDirectories.PROPERTY, saved);
        }
    }

    @Test
    void theDefaultIsTheOldAppsFolderUnderTheHomeFolder() {
        if (System.getenv(AppDirectories.ENVIRONMENT) != null) {
            return; // someone set it for this run: the default is not what is being used
        }
        assertEquals(Path.of(System.getProperty("user.home"), "EnglandTechnologies", "ETVaultGuard"), AppDirectories.root());
    }

    @Test
    void everythingHangsOffOneRoot() {
        System.setProperty(AppDirectories.PROPERTY, "/data/etvg");
        Path root = Path.of("/data/etvg");
        assertEquals(root, AppDirectories.root());
        assertEquals(root.resolve("logs"), AppDirectories.logs());
        assertEquals(root.resolve("users"), AppDirectories.users());
        assertEquals(root.resolve("scratch"), AppDirectories.scratch());
        assertEquals(root.resolve("updates"), AppDirectories.updates());
        assertEquals(root.resolve("config.properties"), AppDirectories.configFile());
    }

    @Test
    void anAccountFolderIsNamedByItsIdAndOnlyByAUuid() {
        System.setProperty(AppDirectories.PROPERTY, "/data/etvg");
        String id = "0342d376-16f5-4cfb-8c0f-33c366821c84";
        assertEquals(Path.of("/data/etvg/users", id), AppDirectories.userDir(id));
        assertEquals(Path.of("/data/etvg/users", id), AppDirectories.userDir(id.toUpperCase()));
        assertThrows(IllegalArgumentException.class, () -> AppDirectories.userDir("../../etc"));
        assertThrows(IllegalArgumentException.class, () -> AppDirectories.userDir("bob"));
    }

    @Test
    void aBlankSettingIsIgnoredAndARelativeOneBecomesAbsolute() {
        System.setProperty(AppDirectories.PROPERTY, "   ");
        assertTrue(AppDirectories.root().isAbsolute());
        System.setProperty(AppDirectories.PROPERTY, "relative/dir");
        assertTrue(AppDirectories.root().isAbsolute());
        assertTrue(AppDirectories.root().endsWith(Path.of("relative", "dir")));
    }
}
