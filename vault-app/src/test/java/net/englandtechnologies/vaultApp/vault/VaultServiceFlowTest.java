package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.vault.KeySlot;
import net.englandtechnologies.crypto.vault.KeyWrapper;
import net.englandtechnologies.crypto.vault.SlotType;
import net.englandtechnologies.crypto.vault.VaultException;
import net.englandtechnologies.crypto.vault.VaultKey;
import net.englandtechnologies.vaultApp.api.ApiClient;
import net.englandtechnologies.vaultApp.api.ApiException;
import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.ApiModels.UserInfo;
import net.englandtechnologies.vaultApp.api.PasswordService;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.api.StubServer;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.api.VaultApi;
import net.englandtechnologies.vaultApp.config.AppConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Setting up, unlocking and locking the vault, and changing the password with a vault, against a stub server that
 * records what the client really sends. The properties that matter: the password, {@code encKey} and the vault key
 * never appear in a request; a wrong password never opens anything; the new slot after a password change opens with
 * the new password and holds the same vault key.
 */
class VaultServiceFlowTest {

    private static final String USER_ID = "11111111-2222-3333-4444-555555555555";
    private static final UUID USER = UUID.fromString(USER_ID);
    private static final String PASSWORD = "correct horse battery staple";
    /** Contract vector 2: this password, salt 00..0f, t=1 m=8192 p=1. */
    private static final String VECTOR_KEY = "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8";
    private static final KdfParameters CHEAP = new KdfParameters(1, 8192, 1);
    private static final String PRELOGIN = "{\"kdf\":\"argon2id\",\"salt\":\"AAECAwQFBgcICQoLDA0ODw\","
            + "\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final String DEFAULTS = "{\"kdf\":\"argon2id\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @TempDir Path dir;
    StubServer stub;
    ApiClient client;
    ExecutorService crypto;
    VaultCache cache;
    VaultService vault;
    long[] clock = {1_000_000};
    Session session;

    @BeforeEach
    void start() throws Exception {
        stub = new StubServer();
        client = new ApiClient(AppConfig.of(stub.url(), Duration.ofSeconds(10), Duration.ofSeconds(10), stub.certificate()));
        crypto = Executors.newSingleThreadExecutor();
        cache = new VaultCache(dir.resolve("cache"));
        vault = new VaultService(client, new VaultApi(client), cache, crypto, dir.resolve("vaults"), dir.resolve("scratch"),
                new UnlockThrottle(() -> clock[0]));
        session = session(false);
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
    }

    @AfterEach
    void stop() throws Exception {
        vault.lock();
        crypto.shutdownNow();
        stub.close();
    }

    private Session session(boolean mustChange) {
        return new Session("T".repeat(43), new UserInfo(USER_ID, "bob", "Bob", mustChange, Role.USER, false),
                Instant.now().plusSeconds(3600), Duration.ofMinutes(15), List.of("files.manage"));
    }

    private static byte[] encKey(String password, byte[] salt, KdfParameters params) {
        try (DerivedKeys keys = ClientKeyDerivation.derive(password.toCharArray(), salt, params)) {
            return keys.encKeyCopy();
        }
    }

    private static byte[] vectorSalt() {
        byte[] salt = new byte[16];
        for (int i = 0; i < 16; i++) {
            salt[i] = (byte) i;
        }
        return salt;
    }

    private static String slotsJson(int revision, KeySlot... slots) {
        StringBuilder b = new StringBuilder("{\"ok\":true,\"revision\":" + revision + ",\"slots\":[");
        for (int i = 0; i < slots.length; i++) {
            KeySlot s = slots[i];
            b.append(i > 0 ? "," : "").append("{\"slotId\":\"").append(s.slotId()).append("\",\"type\":\"").append(s.type())
                    .append("\",\"slotVersion\":").append(s.slotVersion()).append(",\"kdfFlags\":").append(s.kdfFlags())
                    .append(",\"vaultKeyVersion\":").append(s.vaultKeyVersion()).append(",\"wrapped\":\"")
                    .append(Base64.getUrlEncoder().withoutPadding().encodeToString(s.wrapped())).append("\"}");
        }
        return b.append("],\"sync\":{\"available\":false}}").toString();
    }

    private static KeySlot parseSlot(JsonNode s) {
        return new KeySlot(UUID.fromString(s.path("slotId").asString()), SlotType.valueOf(s.path("type").asString()),
                s.path("slotVersion").asInt(), s.path("kdfFlags").asInt(), s.path("vaultKeyVersion").asInt(),
                Base64.getUrlDecoder().decode(s.path("wrapped").asString()));
    }

    private StubServer.Seen requestTo(String method, String path) {
        return stub.requests().stream().filter(r -> r.method().equals(method) && r.path().equals(path)).findFirst().orElseThrow();
    }

    private static Throwable cause(Throwable t) {
        return t instanceof CompletionException && t.getCause() != null ? t.getCause() : t;
    }

    private static boolean allZero(char[] c) {
        for (char x : c) {
            if (x != 0) {
                return false;
            }
        }
        return true;
    }

    /** A vault that exists on the server: slot wrapped for PASSWORD with the vector salt. */
    private VaultKey serverVault(int revision) {
        VaultKey vk = VaultKey.generate();
        byte[] enc = encKey(PASSWORD, vectorSalt(), CHEAP);
        KeySlot slot = KeyWrapper.wrapPassword(USER, enc, vk, 1);
        Arrays.fill(enc, (byte) 0);
        stub.on("GET", "/v1/vault/slots", Reply.json(200, slotsJson(revision, slot)));
        return vk;
    }

    // ------------------------------------------------------------------ set up

    @Test
    void setUpSendsTheKeyAndAWrappedSlotAndNothingElseSecret() {
        stub.on("PUT", "/v1/vault/slots", Reply.json(200, slotsJson(1)));
        char[] password = PASSWORD.toCharArray();

        vault.setUp(session, password).join();

        assertTrue(vault.isUnlockedFor(USER_ID), "setting up leaves the vault open");
        JsonNode body = JSON.readTree(requestTo("PUT", "/v1/vault/slots").body());
        assertEquals(VECTOR_KEY, body.path("currentAuthKey").asString());
        assertEquals(0, body.path("expectedRevision").asInt());
        assertEquals(1, body.path("slots").size());
        KeySlot sent = parseSlot(body.path("slots").get(0));
        assertEquals(SlotType.PASSWORD, sent.type());
        assertEquals(1, sent.vaultKeyVersion());
        assertEquals(0, sent.kdfFlags());

        // The slot opens with the key from this password, and gives the key the client holds.
        byte[] enc = encKey(PASSWORD, vectorSalt(), CHEAP);
        try (VaultKey opened = KeyWrapper.unwrap(USER, enc, sent)) {
            assertArrayEquals(vault.unlockedFor(USER_ID).key().copyBytes(), opened.copyBytes());
        }

        // Nothing secret travels: not the password, not encKey, not the vault key.
        String b64Enc = Base64.getUrlEncoder().withoutPadding().encodeToString(enc);
        String b64Vault = Base64.getUrlEncoder().withoutPadding().encodeToString(vault.unlockedFor(USER_ID).key().copyBytes());
        for (StubServer.Seen r : stub.requests()) {
            assertFalse(r.body().contains("correct horse"), r.body());
            assertFalse(r.body().contains(b64Enc), "encKey must never be sent");
            assertFalse(r.body().contains(b64Vault), "the vault key must never be sent in the clear");
        }
        assertTrue(allZero(password));
        assertTrue(cache.load(USER_ID).isPresent(), "the local copy is saved for offline unlock");
    }

    @Test
    void aWrongPasswordAtSetUpIsRefusedByTheServerAndLeavesTheVaultLocked() {
        stub.on("PUT", "/v1/vault/slots", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        char[] password = "not the password at all".toCharArray();
        CompletionException e = assertThrows(CompletionException.class, () -> vault.setUp(session, password).join());
        assertEquals(Kind.INVALID_CREDENTIALS, ((ApiException) e.getCause()).kind());
        assertFalse(vault.isUnlockedFor(USER_ID));
        assertTrue(allZero(password));
    }

    @Test
    void aSecondComputersSetUpIsToldTheVaultAlreadyExists() {
        stub.on("PUT", "/v1/vault/slots", Reply.json(409, "{\"ok\":false,\"error\":\"vault_conflict\"}"));
        CompletionException e = assertThrows(CompletionException.class, () -> vault.setUp(session, PASSWORD.toCharArray()).join());
        assertEquals(Kind.VAULT_CONFLICT, ((ApiException) e.getCause()).kind());
        assertFalse(vault.isUnlockedFor(USER_ID));
    }

    @Test
    void setUpIsRefusedUntilThePasswordHasBeenChanged() {
        char[] password = PASSWORD.toCharArray();
        CompletionException e = assertThrows(CompletionException.class, () -> vault.setUp(session(true), password).join());
        assertInstanceOf(IllegalStateException.class, e.getCause());
        assertTrue(stub.requests().isEmpty(), "nothing is sent");
        assertTrue(allZero(password));
    }

    // ------------------------------------------------------------------ unlock and lock

    @Test
    void theRightPasswordOpensTheVaultAndGivesBackTheSameKey() {
        try (VaultKey original = serverVault(2)) {
            char[] password = PASSWORD.toCharArray();
            vault.unlock(session, password).join();
            assertTrue(vault.isUnlockedFor(USER_ID));
            assertArrayEquals(original.copyBytes(), vault.unlockedFor(USER_ID).key().copyBytes());
            assertEquals(1, vault.unlockedFor(USER_ID).keyVersion());
            assertTrue(allZero(password));
            assertEquals(2, cache.load(USER_ID).orElseThrow().revision(), "the local copy is refreshed");
            for (StubServer.Seen r : stub.requests()) {
                assertFalse(r.body().contains("correct horse"), r.body());
            }
        }
    }

    @Test
    void aWrongPasswordOpensNothing() {
        try (VaultKey ignored = serverVault(1)) {
            char[] wrong = "a completely different password".toCharArray();
            CompletionException e = assertThrows(CompletionException.class, () -> vault.unlock(session, wrong).join());
            VaultException cause = assertInstanceOf(VaultException.class, e.getCause());
            assertEquals(VaultException.Kind.AUTHENTICATION_FAILED, cause.kind());
            assertFalse(vault.isUnlockedFor(USER_ID));
            assertTrue(allZero(wrong));
        }
    }

    @Test
    void repeatedWrongPasswordsAreSlowedDownAndARightOneResetsIt() {
        try (VaultKey ignored = serverVault(1)) {
            for (int i = 0; i < 3; i++) {
                char[] wrong = ("wrong password number " + i).toCharArray();
                assertThrows(CompletionException.class, () -> vault.unlock(session, wrong).join());
            }
            CompletionException e = assertThrows(CompletionException.class, () -> vault.unlock(session, PASSWORD.toCharArray()).join());
            VaultService.TooManyAttemptsException slow = assertInstanceOf(VaultService.TooManyAttemptsException.class, e.getCause());
            assertTrue(slow.waitSeconds() > 0);
            assertFalse(vault.isUnlockedFor(USER_ID), "even the right password waits");
            clock[0] += 3_000;
            vault.unlock(session, PASSWORD.toCharArray()).join();
            assertTrue(vault.isUnlockedFor(USER_ID));
        }
    }

    @Test
    void anAccountWithoutAVaultSaysSo() {
        stub.on("GET", "/v1/vault/slots", Reply.json(200, slotsJson(0)));
        CompletionException e = assertThrows(CompletionException.class, () -> vault.unlock(session, PASSWORD.toCharArray()).join());
        assertInstanceOf(VaultService.NoVaultException.class, e.getCause());
        assertFalse(vault.status(session).join().hasVault());
    }

    @Test
    void lockingWipesTheKeyAndIsHarmlessTwice() {
        try (VaultKey ignored = serverVault(1)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            VaultKey held = vault.unlockedFor(USER_ID).key();
            vault.lock();
            assertTrue(held.isClosed());
            assertThrows(IllegalStateException.class, held::copyBytes);
            assertNull(vault.unlockedFor(USER_ID));
            vault.lock();
        }
    }

    @Test
    void anotherAccountDoesNotInheritAnOpenVault() {
        try (VaultKey ignored = serverVault(1)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            assertTrue(vault.isUnlockedFor(USER_ID));
            assertFalse(vault.isUnlockedFor("99999999-2222-3333-4444-555555555555"));
        }
    }

    @Test
    void anOlderServerWithoutSlotsIsReportedAsUnsupported() {
        CompletionException e = assertThrows(CompletionException.class, () -> vault.status(session).join());
        assertEquals(Kind.UNSUPPORTED, ((ApiException) e.getCause()).kind());
    }

    // ------------------------------------------------------------------ data from the server that does not fit what was seen

    @Test
    void olderKeyDataThanThisComputerHasSeenIsRefusedNotUsed() {
        try (VaultKey ignored = serverVault(5)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            vault.lock();
            assertEquals(5, cache.load(USER_ID).orElseThrow().revision());

            try (VaultKey replayed = serverVault(3)) {
                CompletionException e = assertThrows(CompletionException.class, () -> vault.unlock(session, PASSWORD.toCharArray()).join());
                VaultService.StaleVaultDataException stale = assertInstanceOf(VaultService.StaleVaultDataException.class, e.getCause());
                assertEquals(VaultService.StaleVaultDataException.Reason.OLDER_THAN_SEEN, stale.reason());
                assertEquals(5, stale.seenRevision());
                assertEquals(3, stale.offeredRevision());
                assertFalse(vault.isUnlockedFor(USER_ID), "the vault was not opened with the replayed slot");
                assertEquals(5, cache.load(USER_ID).orElseThrow().revision(), "and the saved copy was not overwritten");
            }
        }
    }

    @Test
    void forgettingTheSavedCopyLetsARestoredServerBeUsed() {
        try (VaultKey ignored = serverVault(5)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            vault.lock();
            try (VaultKey restored = serverVault(3)) {
                assertThrows(CompletionException.class, () -> vault.unlock(session, PASSWORD.toCharArray()).join());
                vault.forgetSavedCopy(session);
                clock[0] += 60_000;
                vault.unlock(session, PASSWORD.toCharArray()).join();
                assertArrayEquals(restored.copyBytes(), vault.unlockedFor(USER_ID).key().copyBytes());
                assertEquals(3, cache.load(USER_ID).orElseThrow().revision());
            }
        }
    }

    @Test
    void differentSlotsUnderTheSameRevisionAreRefused() {
        try (VaultKey ignored = serverVault(5)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            vault.lock();
            try (VaultKey other = serverVault(5)) { // a different wrapped key, claiming the same revision
                CompletionException e = assertThrows(CompletionException.class, () -> vault.unlock(session, PASSWORD.toCharArray()).join());
                assertEquals(VaultService.StaleVaultDataException.Reason.CHANGED_WITHOUT_NEW_REVISION,
                        assertInstanceOf(VaultService.StaleVaultDataException.class, e.getCause()).reason());
            }
        }
    }

    @Test
    void aChangedSaltUnderTheSameRevisionIsRefused() {
        try (VaultKey ignored = serverVault(5)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            vault.lock();
            stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN.replace("AAECAwQFBgcICQoLDA0ODw", "AQECAwQFBgcICQoLDA0ODw")));
            CompletionException e = assertThrows(CompletionException.class, () -> vault.unlock(session, PASSWORD.toCharArray()).join());
            assertInstanceOf(VaultService.StaleVaultDataException.class, e.getCause());
        }
    }

    @Test
    void aHigherRevisionIsAChangeFromAnotherComputerAndIsAccepted() {
        try (VaultKey ignored = serverVault(5)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            vault.lock();
            try (VaultKey newer = serverVault(6)) {
                vault.unlock(session, PASSWORD.toCharArray()).join();
                assertArrayEquals(newer.copyBytes(), vault.unlockedFor(USER_ID).key().copyBytes());
                assertEquals(6, cache.load(USER_ID).orElseThrow().revision(), "the saved copy moves up");
            }
        }
    }

    @Test
    void theSavedRevisionNeverGoesDownEvenWhenRefreshedFromAnOlderAnswer() {
        try (VaultKey ignored = serverVault(5)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            try (VaultKey older = serverVault(3)) {
                vault.refreshCache(session).join();
                assertEquals(5, cache.load(USER_ID).orElseThrow().revision());
            }
        }
    }

    @Test
    void theFirstUnlockOnANewComputerHasNothingToCompareWithAndWorks() {
        try (VaultKey original = serverVault(2)) {
            assertTrue(cache.load(USER_ID).isEmpty());
            vault.unlock(session, PASSWORD.toCharArray()).join();
            assertArrayEquals(original.copyBytes(), vault.unlockedFor(USER_ID).key().copyBytes());
        }
    }

    // ------------------------------------------------------------------ no connection

    @Test
    void withoutTheServerTheLocalCopyStillOpensTheVault() {
        try (VaultKey original = serverVault(5)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            vault.lock();

            stub.on("POST", "/v1/auth/prelogin", Reply.json(503, "{\"ok\":false,\"error\":\"service_unavailable\"}"));
            stub.on("GET", "/v1/vault/slots", Reply.json(503, "{\"ok\":false,\"error\":\"service_unavailable\"}"));
            assertTrue(vault.status(session).join().offline());

            vault.unlock(session, PASSWORD.toCharArray()).join();
            assertArrayEquals(original.copyBytes(), vault.unlockedFor(USER_ID).key().copyBytes());
        }
    }

    @Test
    void withoutTheServerAndWithoutALocalCopyTheFailureIsShown() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(503, "{\"ok\":false,\"error\":\"service_unavailable\"}"));
        stub.on("GET", "/v1/vault/slots", Reply.json(503, "{\"ok\":false,\"error\":\"service_unavailable\"}"));
        CompletionException e = assertThrows(CompletionException.class, () -> vault.unlock(session, PASSWORD.toCharArray()).join());
        assertEquals(Kind.SERVER_UNAVAILABLE, ((ApiException) e.getCause()).kind());
    }

    @Test
    void aWrongPasswordStillFailsWhenOffline() {
        try (VaultKey ignored = serverVault(1)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            vault.lock();
            stub.on("POST", "/v1/auth/prelogin", Reply.json(503, "{\"ok\":false,\"error\":\"service_unavailable\"}"));
            stub.on("GET", "/v1/vault/slots", Reply.json(503, "{\"ok\":false,\"error\":\"service_unavailable\"}"));
            CompletionException e = assertThrows(CompletionException.class,
                    () -> vault.unlock(session, "not the right one".toCharArray()).join());
            assertInstanceOf(VaultException.class, e.getCause());
        }
    }

    // ------------------------------------------------------------------ folders

    @Test
    void theDefaultFolderIsPerAccountAndAChosenFolderIsRemembered() throws Exception {
        Path def = vault.folderFor(session);
        assertEquals(dir.resolve("vaults").resolve(USER_ID), def);
        Path mine = dir.resolve("my files");
        vault.chooseFolder(session, mine);
        assertEquals(mine.toAbsolutePath().normalize(), vault.folderFor(session));
    }

    // ------------------------------------------------------------------ password change

    private PasswordService passwordService(AtomicInteger refreshed) {
        return new PasswordService(client, new VaultApi(client), crypto, s -> refreshed.incrementAndGet());
    }

    @Test
    void changingThePasswordSendsANewSlotThatOpensWithTheNewPasswordAndHoldsTheSameKey() {
        try (VaultKey original = serverVault(3)) {
            stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
            stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true,\"revision\":4}"));
            AtomicInteger refreshed = new AtomicInteger();
            char[] current = PASSWORD.toCharArray();
            char[] next = "a much better passphrase".toCharArray();

            passwordService(refreshed).changePassword(session, current, next).join();

            JsonNode body = JSON.readTree(requestTo("POST", "/v1/auth/change-password").body());
            assertEquals(VECTOR_KEY, body.path("currentAuthKey").asString());
            assertEquals(3, body.path("expectedRevision").asInt(), "the revision that was read");
            KeySlot sent = parseSlot(body.path("vaultSlot"));
            assertEquals(SlotType.PASSWORD, sent.type());
            assertEquals(1, sent.vaultKeyVersion());

            byte[] newSalt = Base64.getUrlDecoder().decode(body.path("salt").asString());
            byte[] newEnc = encKey("a much better passphrase", newSalt, CHEAP);
            try (VaultKey opened = KeyWrapper.unwrap(USER, newEnc, sent)) {
                assertArrayEquals(original.copyBytes(), opened.copyBytes(), "the same vault key, so no file changes");
            }
            byte[] oldEnc = encKey(PASSWORD, vectorSalt(), CHEAP);
            assertThrows(VaultException.class, () -> KeyWrapper.unwrap(USER, oldEnc, sent), "the old password no longer opens it");

            for (StubServer.Seen r : stub.requests()) {
                assertFalse(r.body().contains("correct horse"), r.body());
                assertFalse(r.body().contains("a much better"), r.body());
                assertFalse(r.body().contains(Base64.getUrlEncoder().withoutPadding().encodeToString(newEnc)), "encKey must never be sent");
            }
            assertEquals(1, refreshed.get(), "the local copy is refreshed");
            assertTrue(allZero(current));
            assertTrue(allZero(next));
        }
    }

    @Test
    void aWrongCurrentPasswordIsCaughtBeforeAnythingIsSent() {
        try (VaultKey ignored = serverVault(3)) {
            stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
            stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true}"));
            char[] wrong = "not my current password".toCharArray();
            CompletionException e = assertThrows(CompletionException.class,
                    () -> passwordService(new AtomicInteger()).changePassword(session, wrong, "a much better passphrase".toCharArray()).join());
            assertEquals(Kind.INVALID_CREDENTIALS, ((ApiException) e.getCause()).kind());
            assertTrue(stub.requests().stream().noneMatch(r -> r.path().equals("/v1/auth/change-password")));
        }
    }

    @Test
    void anAccountWithoutAVaultChangesItsPasswordWithoutASlot() {
        stub.on("GET", "/v1/vault/slots", Reply.json(200, slotsJson(0)));
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true}"));
        AtomicInteger refreshed = new AtomicInteger();
        passwordService(refreshed).changePassword(session, PASSWORD.toCharArray(), "a much better passphrase".toCharArray()).join();
        JsonNode body = JSON.readTree(requestTo("POST", "/v1/auth/change-password").body());
        assertTrue(body.path("vaultSlot").isMissingNode());
        assertTrue(body.path("expectedRevision").isMissingNode());
        assertEquals(0, refreshed.get());
    }

    @Test
    void aServerThatDoesNotKnowSlotsStillChangesThePassword() {
        // GET /v1/vault/slots is not programmed: the stub answers 404, like a server older than the vault.
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true}"));
        passwordService(new AtomicInteger()).changePassword(session, PASSWORD.toCharArray(), "a much better passphrase".toCharArray()).join();
        assertTrue(JSON.readTree(requestTo("POST", "/v1/auth/change-password").body()).path("vaultSlot").isMissingNode());
    }

    @Test
    void aFailureReadingTheSlotsStopsThePasswordChangeInsteadOfRiskingAnOrphanedVault() {
        stub.on("GET", "/v1/vault/slots", Reply.json(500, "{\"ok\":false,\"error\":\"server_error\"}"));
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true}"));
        CompletionException e = assertThrows(CompletionException.class,
                () -> passwordService(new AtomicInteger()).changePassword(session, PASSWORD.toCharArray(), "a much better passphrase".toCharArray()).join());
        assertEquals(Kind.SERVER_UNAVAILABLE, ((ApiException) e.getCause()).kind());
        assertTrue(stub.requests().stream().noneMatch(r -> r.path().equals("/v1/auth/change-password")));
    }

    @Test
    void aStaleRevisionAtPasswordChangeIsReportedAsAConflict() {
        try (VaultKey ignored = serverVault(3)) {
            stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
            stub.on("POST", "/v1/auth/change-password", Reply.json(409, "{\"ok\":false,\"error\":\"vault_conflict\"}"));
            CompletionException e = assertThrows(CompletionException.class,
                    () -> passwordService(new AtomicInteger()).changePassword(session, PASSWORD.toCharArray(), "a much better passphrase".toCharArray()).join());
            assertEquals(Kind.VAULT_CONFLICT, ((ApiException) e.getCause()).kind());
        }
    }

    @Test
    void theLocalCopyIsDroppedWhenItCannotBeRefreshedAfterAPasswordChange() throws Exception {
        try (VaultKey ignored = serverVault(1)) {
            vault.unlock(session, PASSWORD.toCharArray()).join();
            assertTrue(cache.load(USER_ID).isPresent());
            stub.on("POST", "/v1/auth/prelogin", Reply.json(503, "{\"ok\":false,\"error\":\"service_unavailable\"}"));
            vault.refreshCache(session).join();
            assertTrue(cache.load(USER_ID).isEmpty(), "a stale copy would only open with the old password");
        }
    }

    @Test
    void theSessionTokenAndKeysAreNeverInToString() {
        assertNotNull(vault);
        assertFalse(session.toString().contains("TTTT"));
    }
}
