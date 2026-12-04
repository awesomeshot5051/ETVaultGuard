package net.englandtechnologies.vaultApp.update;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The rules that decide whether an update is mandatory, which part of the notes is shown as important,
 * and which checksum belongs to this computer.
 */
class ReleaseNotesTest {

    // ------------------------------------------------------------ Update Required

    @Test
    void updateRequiredInTheTitleMakesItMandatory() {
        assertTrue(ReleaseNotes.isUpdateRequired("Version 10.1 - Update Required", "Some notes"));
        assertTrue(ReleaseNotes.isUpdateRequired("UPDATE REQUIRED: security fix", null));
        assertTrue(ReleaseNotes.isUpdateRequired("!update required!", ""));
    }

    @Test
    void updateRequiredInTheFirstLineOrAHeadingMakesItMandatory() {
        assertTrue(ReleaseNotes.isUpdateRequired("10.1", "Update Required\n\nThings changed."));
        assertTrue(ReleaseNotes.isUpdateRequired("10.1", "\n\n  Update required  \nmore"));
        assertTrue(ReleaseNotes.isUpdateRequired("10.1", "Intro text\n\n## Update Required\n- fixes"));
        assertTrue(ReleaseNotes.isUpdateRequired("10.1", "Intro\n# update required (security)\n"));
    }

    @Test
    void aMentionDeepInTheBodyDoesNotForceAnything() {
        assertFalse(ReleaseNotes.isUpdateRequired("10.1", "New features.\n\nThis is a normal release, an update required for "
                + "nothing, but see the notes of 9.0 where an update required a restart."));
        assertFalse(ReleaseNotes.isUpdateRequired("10.1", "Intro\n\n- Update required only for old servers"));
    }

    @Test
    void aNegationDoesNotForceAnything() {
        assertFalse(ReleaseNotes.isUpdateRequired("10.1 - No update required", "x"));
        assertFalse(ReleaseNotes.isUpdateRequired("10.1", "## Not update required\ntext"));
        assertFalse(ReleaseNotes.isUpdateRequired("10.1", "No Update Required\nbody"));
    }

    @Test
    void ordinaryReleasesAreOptional() {
        assertFalse(ReleaseNotes.isUpdateRequired("Version 10.1", "## What's new\n- things"));
        assertFalse(ReleaseNotes.isUpdateRequired(null, null));
        assertFalse(ReleaseNotes.isUpdateRequired("", ""));
        assertFalse(ReleaseNotes.isUpdateRequired("Updated required libraries", "x"), "'updated' is not 'update'");
    }

    // ------------------------------------------------------------ !IMPORTANT!

    @Test
    void theImportantSectionIsExtractedUntilTheNextHeading() {
        String notes = "## What's new\n- a\n\n## !IMPORTANT!\nBack up your vault first.\nThen update.\n\n## Other\n- b";
        assertEquals("Back up your vault first.\nThen update.", ReleaseNotes.importantSection(notes));
    }

    @Test
    void textOnTheSameLineAsTheMarkerIsKept() {
        assertEquals("Read this.", ReleaseNotes.importantSection("!IMPORTANT! Read this.\n## Next"));
    }

    @Test
    void severalImportantSectionsAreSeparated() {
        String notes = "# !IMPORTANT!\nFirst\n# !IMPORTANT!\nSecond";
        assertEquals("First\n---\nSecond", ReleaseNotes.importantSection(notes));
    }

    @Test
    void noMarkerMeansNoImportantSection() {
        assertNull(ReleaseNotes.importantSection("## Notes\n- a"));
        assertNull(ReleaseNotes.importantSection(""));
        assertNull(ReleaseNotes.importantSection(null));
        assertNull(ReleaseNotes.importantSection("## !IMPORTANT!\n\n## Next"), "an empty section shows nothing");
    }

    // ------------------------------------------------------------ checksums

    private static final String HEX_A = "a".repeat(64);
    private static final String HEX_B = "0123456789abcdef".repeat(4);

    @Test
    void theChecksumForThisComputersInstallerIsFound() {
        String notes = "## Downloads\nSHA256 windows: " + HEX_A + "\nSHA256 linux: " + HEX_B + "\n";
        assertEquals(HEX_A, ReleaseNotes.checksumFor(notes, UpdateTarget.WINDOWS));
        assertEquals(HEX_B, ReleaseNotes.checksumFor(notes, UpdateTarget.LINUX));
        assertNull(ReleaseNotes.checksumFor(notes, UpdateTarget.MACOS));
    }

    @Test
    void checksumLinesAreFlexibleAboutDecorationAndCase() {
        assertEquals(HEX_A, ReleaseNotes.checksumFor("- SHA-256 Windows = " + HEX_A.toUpperCase(), UpdateTarget.WINDOWS));
        assertEquals(HEX_A, ReleaseNotes.checksumFor("* sha256 windows: " + HEX_A, UpdateTarget.WINDOWS));
    }

    @Test
    void malformedChecksumsAreIgnoredSoTheyCannotBeMistakenForOnes() {
        for (String bad : new String[]{"SHA256 windows: " + "a".repeat(63), "SHA256 windows: " + "a".repeat(65),
                "SHA256 windows: " + "g".repeat(64), "sha256 windows " + HEX_A, "see SHA256 windows: " + HEX_A + " here",
                "SHA256 plan9: " + HEX_A}) {
            assertNull(ReleaseNotes.checksumFor(bad, UpdateTarget.WINDOWS), bad);
        }
        assertNull(ReleaseNotes.checksumFor(null, UpdateTarget.WINDOWS));
    }
}
