package net.englandtechnologies.vaultApp.update;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VersionsTest {

    @Test
    void aHigherNumberIsNewerAtAnyPosition() {
        assertTrue(Versions.isNewer("10.1", "10.0"));
        assertTrue(Versions.isNewer("11.0", "10.9"));
        assertTrue(Versions.isNewer("10.0.1", "10.0"));
        assertTrue(Versions.isNewer("10.0", "9.1"));
        assertTrue(Versions.isNewer("10.10", "10.9"), "numbers are compared as numbers, not text");
    }

    @Test
    void equalOrOlderIsNeverNewer() {
        assertFalse(Versions.isNewer("10.0", "10.0"));
        assertFalse(Versions.isNewer("10.0.0", "10.0"), "a missing part is zero");
        assertFalse(Versions.isNewer("9.1", "10.0"));
        assertFalse(Versions.isNewer("10.0", "10.0.1"));
    }

    @Test
    void aLeadingVAndASuffixAreIgnored() {
        assertTrue(Versions.isNewer("v10.1", "10.0"));
        assertTrue(Versions.isNewer("v10.1-beta", "v10.0"));
        assertEquals("10.1", Versions.normalize("v10.1-beta"));
        assertEquals("10.0.2", Versions.normalize(" V10.0.2 "));
    }

    @Test
    void textThatIsNotAVersionNeverCountsAsNewer() {
        for (String junk : new String[]{null, "", "latest", "v", "x.y", "..", "1..2", ".5", "10.", "unknown"}) {
            assertFalse(Versions.isNewer(junk, "10.0"), "remote " + junk);
            assertFalse(Versions.isNewer("11.0", junk), "local " + junk);
        }
    }

    @Test
    void absurdlyLongNumbersDoNotCrash() {
        assertTrue(Versions.isNewer("99999999999999999999999.0", "10.0"));
        assertFalse(Versions.isNewer("10.0", "99999999999999999999999.0"));
    }
}
