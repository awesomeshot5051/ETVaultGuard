package net.englandtechnologies.vaultApp.api;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SchemePinsAndOriginTest {

    @TempDir
    Path dir;

    @Test
    void aPinOnlyGoesUpAndSurvivesARestart() {
        Path file = dir.resolve("scheme-pins.json");
        SchemePins pins = SchemePins.inFile(file, "https://api.example.net");
        assertEquals(Optional.empty(), pins.get("Bob"));
        assertFalse(pins.forbidsV1("bob"));

        pins.raise("bob", SchemePins.State.V2_PENDING);
        assertTrue(pins.isV2("bob"));
        assertFalse(pins.forbidsV1("bob"), "pending still allows the old login as a fallback");

        pins.raise("bob", SchemePins.State.V2);
        pins.raise("bob", SchemePins.State.V2_PENDING);
        assertTrue(pins.forbidsV1(" BOB "), "the account name is normalized like the server does, and a pin never goes down");

        SchemePins again = SchemePins.inFile(file, "https://api.example.net");
        assertTrue(again.forbidsV1("bob"));
        assertEquals(Optional.empty(), SchemePins.inFile(file, "https://other.example.net").get("bob"), "pins are per server");
    }

    @Test
    void theFileIsOwnerOnly() throws Exception {
        Assumptions.assumeTrue(dir.getFileSystem().supportedFileAttributeViews().contains("posix"));
        Path file = dir.resolve("scheme-pins.json");
        SchemePins.inFile(file, "https://api.example.net").raise("bob", SchemePins.State.V2);
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
    }

    @Test
    void onlyAnExplicitForgetLiftsAPin() {
        SchemePins pins = SchemePins.inMemory();
        pins.raise("bob", SchemePins.State.V2);
        pins.forget("bob");
        assertFalse(pins.isV2("bob"));
    }

    @Test
    void aDamagedFileIsTreatedAsEmptyAndNeverCrashes() throws Exception {
        Path file = dir.resolve("scheme-pins.json");
        Files.writeString(file, "{not json");
        assertEquals(Optional.empty(), SchemePins.inFile(file, "https://api.example.net").get("bob"));
    }

    @Test
    void theOriginAndHostComeFromTheConfiguredAddress() {
        assertEquals("https://api.example.net", ServerOrigin.of("https://API.Example.NET/").origin());
        assertEquals("https://api.example.net", ServerOrigin.of("https://api.example.net:443").origin());
        assertEquals("https://api.example.net:8443", ServerOrigin.of("https://api.example.net:8443/some/path").origin());
        assertEquals("api.example.net", ServerOrigin.of("https://API.example.net:8443").host());
        assertEquals("::1", ServerOrigin.of("https://[::1]:9000").host());
        assertEquals("https://[::1]:9000", ServerOrigin.of("https://[::1]:9000").origin());
        assertThrows(IllegalArgumentException.class, () -> ServerOrigin.of("http://api.example.net"));
        assertThrows(IllegalArgumentException.class, () -> ServerOrigin.of("https://user@api.example.net"));
    }

    @Test
    void theServerIdMustBeExactlyTheConfiguredHost() {
        ServerOrigin origin = ServerOrigin.of("https://api.example.net:8443");
        assertTrue(origin.matchesServerId("api.example.net"));
        assertTrue(origin.matchesServerId("API.EXAMPLE.NET"));
        for (String wrong : new String[]{"example.net", "evil.api.example.net", "api.example.net:8443", "api.example.net.", " api.example.net", "", null}) {
            assertFalse(origin.matchesServerId(wrong), String.valueOf(wrong));
        }
    }
}
