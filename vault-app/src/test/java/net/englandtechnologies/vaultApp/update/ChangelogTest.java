package net.englandtechnologies.vaultApp.update;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CHANGELOG.md is what the GitHub release notes are made from. The section for the current version must
 * exist, and the update window must read it the way it is meant to be read.
 */
class ChangelogTest {

    private static String sectionFor(String version) throws Exception {
        Path changelog = Path.of(System.getProperty("user.dir")).resolve("../CHANGELOG.md").normalize();
        assertTrue(Files.exists(changelog), "CHANGELOG.md is missing at " + changelog);
        Pattern heading = Pattern.compile("^##\\s+\\[?" + Pattern.quote(version) + "\\]?(\\s.*)?$");
        List<String> section = new ArrayList<>();
        boolean in = false;
        for (String line : Files.readAllLines(changelog)) {
            if (heading.matcher(line).matches()) {
                in = true;
            } else if (in && line.startsWith("## ")) {
                break;
            } else if (in) {
                section.add(line);
            }
        }
        return in ? String.join("\n", section).trim() : null;
    }

    @Test
    void theCurrentVersionHasAChangelogSection() throws Exception {
        String version = System.getProperty("etvg.expectedVersion");
        String section = sectionFor(version);
        assertNotNull(section, "CHANGELOG.md has no '## [" + version + "]' section; the release task would refuse to run");
        assertFalse(section.isBlank(), "the changelog section for " + version + " is empty");
    }

    @Test
    void theUpdateWindowReadsTheNotesAsIntended() throws Exception {
        String section = sectionFor(System.getProperty("etvg.expectedVersion"));
        String title = "ETVaultGuard " + System.getProperty("etvg.expectedVersion");
        assertFalse(ReleaseNotes.isUpdateRequired(title, section),
                "the notes must not accidentally make the update mandatory; that is decided by the title (publishGithubRelease -PupdateRequired=true)");
        String important = ReleaseNotes.importantSection(section);
        if (section.contains("!IMPORTANT!")) {
            assertNotNull(important, "an !IMPORTANT! heading is there but the update window would show nothing");
            assertFalse(important.contains("### Added"), "the important section must stop at the next heading");
        }
    }

    @Test
    void aVersionNineCopyOfTheRulesStillWorks() {
        // The title is what makes an update mandatory when it is published with -PupdateRequired=true.
        assertTrue(ReleaseNotes.isUpdateRequired("ETVaultGuard 10.0 - Update Required", "### Added\n- x"));
    }
}
