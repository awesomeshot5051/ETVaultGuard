package net.englandtechnologies.vaultApp;

import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The version is set once, in gradle.properties. These tests check that it really reaches the
 * program (version.properties is filled in by the build), so a release cannot ship a jar that
 * reports the wrong version.
 */
class VersionTest {

    private static String programVersion() throws Exception {
        try (InputStream in = VersionTest.class.getResourceAsStream("/version.properties")) {
            assertNotNull(in, "version.properties is missing from the program");
            Properties props = new Properties();
            props.load(in);
            return props.getProperty("app.version");
        }
    }

    @Test
    void theProgramReportsTheVersionFromGradleProperties() throws Exception {
        String expected = System.getProperty("etvg.expectedVersion");
        assertNotNull(expected, "the build must pass etvg.expectedVersion (see vault-app/build.gradle)");
        assertEquals(expected, programVersion());
    }

    @Test
    void theVersionIsFilledInAndLooksLikeAVersion() throws Exception {
        String version = programVersion();
        assertTrue(version.matches("\\d+\\.\\d+(\\.\\d+)?"), "unexpected version text: " + version);
        assertTrue(!version.contains("${"), "the placeholder was not replaced");
    }

    @Test
    void thisIsVersionEleven() {
        // The release this build file set was written for. Change it together with gradle.properties.
        assertTrue(System.getProperty("etvg.expectedVersion").startsWith("11."), "gradle.properties is not at 11.x");
    }
}
