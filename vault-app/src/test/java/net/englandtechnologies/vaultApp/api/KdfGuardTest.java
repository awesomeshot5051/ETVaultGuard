package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.KdfPolicy;
import net.englandtechnologies.vaultApp.api.ApiModels.KdfDefaults;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The checks that stop a server from making the client protect a password cheaply, and the pin file behind them.
 */
class KdfGuardTest {

    private static final String SERVER = "https://api.example.test";
    private static final byte[] SALT = new byte[16];

    @TempDir Path dir;
    Path pinFile;
    KdfGuard guard;

    @BeforeEach
    void setUp() {
        pinFile = dir.resolve("kdf-pins.json");
        guard = new KdfGuard(KdfPolicy.PRODUCTION, new KdfPins(pinFile), SERVER);
    }

    private static Prelogin pre(int iterations, int memoryKiB, int lanes, int version) {
        return new Prelogin(SALT, new KdfParameters(iterations, memoryKiB, lanes), version);
    }

    private static KdfDefaults defaults(int iterations, int memoryKiB, int lanes) {
        return new KdfDefaults(new KdfParameters(iterations, memoryKiB, lanes), 1);
    }

    private static KdfRejectedException refused(Runnable action, KdfRejectedException.Reason reason) {
        KdfRejectedException e = assertThrows(KdfRejectedException.class, action::run);
        assertEquals(reason, e.reason());
        assertEquals(ApiException.Kind.KDF_REJECTED, e.kind());
        return e;
    }

    // ------------------------------------------------------------------ the floor

    @Test
    void settingsAtOrAboveTheFloorPassWithNoPin() {
        assertDoesNotThrow(() -> guard.checkPrelogin("bob", pre(3, 65536, 4, 1)));
        assertDoesNotThrow(() -> guard.checkPrelogin("bob", pre(5, 262144, 1, 1)));
    }

    @Test
    void settingsBelowTheFloorAreRefusedEvenForAnAccountSeenForTheFirstTime() {
        KdfRejectedException e = refused(() -> guard.checkPrelogin("bob", pre(1, 8192, 1, 1)), KdfRejectedException.Reason.BELOW_FLOOR);
        assertEquals(new KdfParameters(1, 8192, 1), e.offered());
        assertNull(e.pinned());
        refused(() -> guard.checkPrelogin("bob", pre(2, 65536, 4, 1)), KdfRejectedException.Reason.BELOW_FLOOR);
        refused(() -> guard.checkPrelogin("bob", pre(3, 32768, 4, 1)), KdfRejectedException.Reason.BELOW_FLOOR);
    }

    @Test
    void anUnknownVersionIsRefused() {
        refused(() -> guard.checkPrelogin("bob", pre(3, 65536, 4, 2)), KdfRejectedException.Reason.UNKNOWN_VERSION);
    }

    @Test
    void aPermissiveGuardOnlyKeepsTheHardBoundsAndRemembersNothing() {
        KdfGuard permissive = KdfGuard.permissive();
        assertDoesNotThrow(() -> permissive.checkPrelogin("bob", pre(1, 8192, 1, 1)));
        permissive.remember("bob", new KdfParameters(3, 65536, 4), 1);
        assertDoesNotThrow(() -> permissive.checkPrelogin("bob", pre(1, 8192, 1, 1)), "no pin, so no downgrade check");
    }

    // ------------------------------------------------------------------ pins

    @Test
    void afterASuccessfulSignInWeakerSettingsAreRefusedBeforeAnythingIsDerived() {
        guard.remember("bob", new KdfParameters(4, 131072, 4), 1);
        KdfRejectedException e = refused(() -> guard.checkPrelogin("bob", pre(3, 65536, 4, 1)),
                KdfRejectedException.Reason.WEAKER_THAN_PINNED);
        assertEquals(new KdfParameters(4, 131072, 4), e.pinned());
        assertEquals(new KdfParameters(3, 65536, 4), e.offered());
        assertEquals("bob", e.username());
    }

    @Test
    void lessMemoryAloneOrFewerPassesAloneIsWeaker() {
        guard.remember("bob", new KdfParameters(4, 131072, 4), 1);
        refused(() -> guard.checkPrelogin("bob", pre(4, 65536, 4, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
        refused(() -> guard.checkPrelogin("bob", pre(3, 131072, 4, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
    }

    @Test
    void equalStrongerAndDifferentLaneCountsAreAccepted() {
        guard.remember("bob", new KdfParameters(3, 65536, 4), 1);
        assertDoesNotThrow(() -> guard.checkPrelogin("bob", pre(3, 65536, 4, 1)));
        assertDoesNotThrow(() -> guard.checkPrelogin("bob", pre(4, 131072, 4, 1)));
        assertDoesNotThrow(() -> guard.checkPrelogin("bob", pre(3, 65536, 1, 1)), "fewer lanes is not weaker");
    }

    @Test
    void thePinOnlyMovesUpOnItsOwn() {
        guard.remember("bob", new KdfParameters(4, 131072, 4), 1);
        guard.remember("bob", new KdfParameters(3, 65536, 2), 1); // a weaker proof must not lower the pin
        refused(() -> guard.checkPrelogin("bob", pre(3, 65536, 2, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
        guard.remember("bob", new KdfParameters(5, 262144, 4), 1);
        assertDoesNotThrow(() -> guard.checkPrelogin("bob", pre(5, 262144, 4, 1)));
        refused(() -> guard.checkPrelogin("bob", pre(4, 131072, 4, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
    }

    @Test
    void thePersonCanAcceptWeakerSettingsOnPurposeAndThePinFollows() {
        guard.remember("bob", new KdfParameters(4, 131072, 4), 1);
        guard.acceptWeaker("bob", new KdfParameters(3, 65536, 4), 1);
        assertDoesNotThrow(() -> guard.checkPrelogin("bob", pre(3, 65536, 4, 1)));
        refused(() -> guard.checkPrelogin("bob", pre(3, 65536 / 2, 4, 1)), KdfRejectedException.Reason.BELOW_FLOOR);
    }

    @Test
    void acceptingNeverGetsAroundTheFloor() {
        guard.acceptWeaker("bob", new KdfParameters(1, 8192, 1), 1);
        refused(() -> guard.checkPrelogin("bob", pre(1, 8192, 1, 1)), KdfRejectedException.Reason.BELOW_FLOOR);
    }

    @Test
    void pinsAreKeptPerServerAndPerAccountName() {
        guard.remember("bob", new KdfParameters(4, 131072, 4), 1);
        KdfGuard other = new KdfGuard(KdfPolicy.PRODUCTION, new KdfPins(pinFile), "https://other.example.test");
        assertDoesNotThrow(() -> other.checkPrelogin("bob", pre(3, 65536, 4, 1)), "another server is another account");
        assertDoesNotThrow(() -> guard.checkPrelogin("carol", pre(3, 65536, 4, 1)), "another account has no pin");
    }

    @Test
    void theAccountNameIsNormalizedTheWayTheServerDoes() {
        guard.remember("Bob", new KdfParameters(4, 131072, 4), 1);
        refused(() -> guard.checkPrelogin("  bob ", pre(3, 65536, 4, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
        refused(() -> guard.checkPrelogin("BOB", pre(3, 65536, 4, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
        guard.remember("ａlice", new KdfParameters(4, 131072, 4), 1); // a full-width "a"
        refused(() -> guard.checkPrelogin("alice", pre(3, 65536, 4, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
    }

    @Test
    void theServerAddressIsNotCaseSensitive() {
        guard.remember("bob", new KdfParameters(4, 131072, 4), 1);
        KdfGuard upper = new KdfGuard(KdfPolicy.PRODUCTION, new KdfPins(pinFile), SERVER.toUpperCase());
        refused(() -> upper.checkPrelogin("bob", pre(3, 65536, 4, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
    }

    // ------------------------------------------------------------------ new accounts and new passwords

    @Test
    void aNewAccountOnlyNeedsTheFloor() {
        assertDoesNotThrow(() -> guard.checkNewAccount(defaults(3, 65536, 4)));
        refused(() -> guard.checkNewAccount(defaults(1, 8192, 1)), KdfRejectedException.Reason.BELOW_FLOOR);
        refused(() -> guard.checkNewAccount(new KdfDefaults(new KdfParameters(3, 65536, 4), 9)), KdfRejectedException.Reason.UNKNOWN_VERSION);
    }

    @Test
    void aNewPasswordMayNotBeWeakerThanTheAccountHasNow() {
        guard.remember("bob", new KdfParameters(4, 131072, 4), 1);
        assertDoesNotThrow(() -> guard.checkNewPassword("bob", defaults(4, 131072, 4)));
        assertDoesNotThrow(() -> guard.checkNewPassword("bob", defaults(5, 262144, 4)));
        refused(() -> guard.checkNewPassword("bob", defaults(3, 65536, 4)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
        refused(() -> guard.checkNewPassword("bob", defaults(1, 8192, 1)), KdfRejectedException.Reason.BELOW_FLOOR);
    }

    // ------------------------------------------------------------------ the pin file

    @Test
    void pinsSurviveARestart() {
        guard.remember("bob", new KdfParameters(4, 131072, 4), 1);
        KdfGuard restarted = new KdfGuard(KdfPolicy.PRODUCTION, new KdfPins(pinFile), SERVER);
        refused(() -> restarted.checkPrelogin("bob", pre(3, 65536, 4, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
    }

    @Test
    void aMissingOrDamagedPinFileFallsBackToTheFloorAlone() throws IOException {
        assertTrue(new KdfPins(pinFile).get(KdfPins.key(SERVER, "bob")).isEmpty());
        Files.writeString(pinFile, "{ not json at all");
        assertDoesNotThrow(() -> guard.checkPrelogin("bob", pre(3, 65536, 4, 1)));
        refused(() -> guard.checkPrelogin("bob", pre(1, 8192, 1, 1)), KdfRejectedException.Reason.BELOW_FLOOR);
        // and it can be written again over the damage
        guard.remember("bob", new KdfParameters(4, 131072, 4), 1);
        refused(() -> guard.checkPrelogin("bob", pre(3, 65536, 4, 1)), KdfRejectedException.Reason.WEAKER_THAN_PINNED);
    }

    @Test
    void aPinWithImpossibleNumbersIsIgnoredNotTrusted() throws IOException {
        Files.writeString(pinFile, "{\"format\":1,\"pins\":{\"" + KdfPins.key(SERVER, "bob")
                + "\":{\"iterations\":99999,\"memoryKiB\":1,\"parallelism\":0,\"version\":1}}}");
        assertTrue(new KdfPins(pinFile).get(KdfPins.key(SERVER, "bob")).isEmpty());
        assertDoesNotThrow(() -> guard.checkPrelogin("bob", pre(3, 65536, 4, 1)));
    }

    @Test
    void savingLeavesOneFileWithOwnerOnlyPermissions() throws IOException {
        guard.remember("bob", new KdfParameters(3, 65536, 4), 1);
        guard.remember("carol", new KdfParameters(3, 65536, 4), 1);
        try (var files = Files.list(dir)) {
            assertEquals(1, files.count(), "no temporary file is left behind");
        }
        if (java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(pinFile)));
        }
        assertFalse(Files.readString(pinFile).contains("password"), "nothing secret is in it");
        assertNotNull(new KdfPins(pinFile).get(KdfPins.key(SERVER, "carol")).orElse(null));
    }

    @Test
    void aFloorBuiltFromSettingsWorksLikeAnyOther() {
        KdfGuard custom = new KdfGuard(new KdfPolicy(2, 16384, Set.of(1)), null, SERVER);
        assertDoesNotThrow(() -> custom.checkPrelogin("bob", pre(2, 16384, 1, 1)));
        refused(() -> custom.checkPrelogin("bob", pre(1, 16384, 1, 1)), KdfRejectedException.Reason.BELOW_FLOOR);
    }
}
