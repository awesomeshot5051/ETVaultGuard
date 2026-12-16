package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.vault.KeySlot;
import net.englandtechnologies.crypto.vault.KeyWrapper;
import net.englandtechnologies.crypto.vault.RecoveryKey;
import net.englandtechnologies.crypto.vault.SlotType;
import net.englandtechnologies.crypto.vault.VaultException;
import net.englandtechnologies.crypto.vault.VaultKey;
import net.englandtechnologies.vaultApp.api.ApiClient;
import net.englandtechnologies.vaultApp.api.ApiException;
import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.ApiModels.UserInfo;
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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The recovery key: making one for an unlocked vault, replacing it, and opening the vault with it. A stub server records
 * what the client really sends. The properties that matter: the key and the vault key never appear in a request; a wrong
 * key opens nothing and is counted, a typing mistake is neither sent nor counted; and a new key makes the old one useless.
 */
class RecoveryKeyFlowTest {

    private static final String USER_ID = "11111111-2222-3333-4444-555555555555";
    private static final UUID USER = UUID.fromString(USER_ID);
    private static final String PASSWORD = "correct horse battery staple";
    private static final String VECTOR_KEY = "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8";
    private static final KdfParameters CHEAP = new KdfParameters(1, 8192, 1);
    private static final String PRELOGIN = "{\"kdf\":\"argon2id\",\"salt\":\"AAECAwQFBgcICQoLDA0ODw\","
            + "\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @TempDir Path dir;
    StubServer stub;
    ApiClient client;
    ExecutorService crypto;
    VaultCache cache;
    VaultService vault;
    long[] clock = {1_000_000};
    Session session;
    VaultKey vaultKey;
    KeySlot passwordSlot;

    @BeforeEach
    void start() throws Exception {
        stub = new StubServer();
        client = new ApiClient(AppConfig.of(stub.url(), Duration.ofSeconds(10), Duration.ofSeconds(10), stub.certificate()));
        crypto = Executors.newSingleThreadExecutor();
        cache = new VaultCache(dir.resolve("cache"));
        vault = new VaultService(client, new VaultApi(client), cache, crypto, dir.resolve("vaults"), dir.resolve("scratch"),
                new UnlockThrottle(() -> clock[0]));
        session = new Session("T".repeat(43), new UserInfo(USER_ID, "bob", "Bob", false, Role.USER, false),
                Instant.now().plusSeconds(3600), Duration.ofMinutes(15), List.of("files.manage"));
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        vaultKey = VaultKey.generate();
        byte[] salt = new byte[16];
        for (int i = 0; i < 16; i++) {
            salt[i] = (byte) i;
        }
        try (DerivedKeys keys = ClientKeyDerivation.derive(PASSWORD.toCharArray(), salt, CHEAP)) {
            byte[] enc = keys.encKeyCopy();
            passwordSlot = KeyWrapper.wrapPassword(USER, enc, vaultKey, 1);
            Arrays.fill(enc, (byte) 0);
        }
    }

    @AfterEach
    void stop() throws Exception {
        vault.lock();
        vaultKey.close();
        crypto.shutdownNow();
        stub.close();
    }

    private static String slotsJson(int revision, List<KeySlot> slots) {
        StringBuilder b = new StringBuilder("{\"ok\":true,\"revision\":" + revision + ",\"slots\":[");
        for (int i = 0; i < slots.size(); i++) {
            KeySlot s = slots.get(i);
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

    private void serverHas(int revision, KeySlot... slots) {
        stub.on("GET", "/v1/vault/slots", Reply.json(200, slotsJson(revision, List.of(slots))));
    }

    /** A server that stores what is put to it and answers with it, one revision higher. */
    private void serverStoresPuts(int revisionAfter) {
        stub.handle("PUT", "/v1/vault/slots", seen -> {
            List<KeySlot> stored = new ArrayList<>();
            for (JsonNode s : JSON.readTree(seen.body()).path("slots")) {
                stored.add(parseSlot(s));
            }
            return Reply.json(200, slotsJson(revisionAfter, stored));
        });
    }

    private StubServer.Seen put() {
        return stub.requests().stream().filter(r -> r.method().equals("PUT")).findFirst().orElseThrow();
    }

    private static Throwable cause(Throwable t) {
        return t instanceof CompletionException && t.getCause() != null ? t.getCause() : t;
    }

    private void unlockWithPassword() {
        vault.unlock(session, PASSWORD.toCharArray()).join();
        assertTrue(vault.isUnlockedFor(USER_ID));
    }

    private KeySlot recoverySlotFor(RecoveryKey key) {
        return KeyWrapper.wrapRecovery(USER, key, vaultKey, 1);
    }

    private static boolean allZero(char[] c) {
        for (char x : c) {
            if (x != 0) {
                return false;
            }
        }
        return true;
    }

    // ------------------------------------------------------------------ making one

    @Test
    void aRecoveryKeyIsMadeAndStoredNextToThePasswordSlotAndNothingSecretTravels() {
        serverHas(2, passwordSlot);
        serverStoresPuts(3);
        unlockWithPassword();
        char[] password = PASSWORD.toCharArray();

        String text = vault.createRecoveryKey(session, password).join();

        JsonNode body = JSON.readTree(put().body());
        assertEquals(VECTOR_KEY, body.path("currentAuthKey").asString(), "the password proof the server asks for");
        assertEquals(2, body.path("expectedRevision").asInt(), "the revision that was read");
        assertEquals(2, body.path("slots").size());
        KeySlot sentPassword = parseSlot(body.path("slots").get(0));
        KeySlot sentRecovery = parseSlot(body.path("slots").get(1));
        assertEquals(passwordSlot, sentPassword, "the password slot is carried unchanged");
        assertEquals(SlotType.RECOVERY, sentRecovery.type());
        assertEquals(1, sentRecovery.vaultKeyVersion());

        // The text opens the slot that was sent, and gives the vault key.
        try (RecoveryKey key = RecoveryKey.parse(text); VaultKey opened = KeyWrapper.unwrapRecovery(USER, key, sentRecovery)) {
            assertArrayEquals(vaultKey.copyBytes(), opened.copyBytes());
            String keyBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(key.copyBytes());
            String vaultBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(vaultKey.copyBytes());
            for (StubServer.Seen r : stub.requests()) {
                assertFalse(r.body().contains(text.replace("-", "")), "the recovery key text is never sent");
                assertFalse(r.body().contains(keyBase64), "the recovery key bytes are never sent");
                assertFalse(r.body().contains(vaultBase64), "the vault key is never sent in the clear");
                assertFalse(r.body().contains("correct horse"), r.body());
            }
        }
        assertTrue(allZero(password));
        assertEquals(3, cache.load(USER_ID).orElseThrow().revision(), "the local copy follows the new revision");
        assertTrue(vault.isUnlockedFor(USER_ID), "making a key does not lock the vault");
    }

    @Test
    void aNewKeyReplacesTheOldOneAndTheOldKeyIsUseless() {
        RecoveryKey old = RecoveryKey.generate();
        KeySlot oldSlot = recoverySlotFor(old);
        serverHas(2, passwordSlot, oldSlot);
        serverStoresPuts(3);
        unlockWithPassword();

        String text = vault.createRecoveryKey(session, PASSWORD.toCharArray()).join();

        JsonNode body = JSON.readTree(put().body());
        assertEquals(2, body.path("slots").size(), "still one password slot and one recovery slot");
        KeySlot sentRecovery = parseSlot(body.path("slots").get(1));
        assertNotEquals(oldSlot.slotId(), sentRecovery.slotId());
        assertThrows(VaultException.class, () -> KeyWrapper.unwrapRecovery(USER, old, sentRecovery), "the old key opens nothing now");
        try (RecoveryKey fresh = RecoveryKey.parse(text)) {
            KeyWrapper.unwrapRecovery(USER, fresh, sentRecovery).close();
        }
        old.close();
    }

    @Test
    void otherSlotsAreKeptWhenARecoveryKeyIsMade() {
        KeySlot device = new KeySlot(UUID.randomUUID(), SlotType.DEVICE, 1, 0, 1, passwordSlot.wrapped());
        serverHas(5, passwordSlot, device);
        serverStoresPuts(6);
        unlockWithPassword();
        vault.createRecoveryKey(session, PASSWORD.toCharArray()).join();
        JsonNode slots = JSON.readTree(put().body()).path("slots");
        assertEquals(3, slots.size());
        assertEquals(device, parseSlot(slots.get(1)));
    }

    @Test
    void aLockedVaultCannotMakeAKeyAndNothingIsSent() {
        serverHas(2, passwordSlot);
        char[] password = PASSWORD.toCharArray();
        CompletionException e = assertThrows(CompletionException.class, () -> vault.createRecoveryKey(session, password).join());
        assertInstanceOf(IllegalStateException.class, e.getCause());
        assertTrue(stub.requests().isEmpty());
        assertTrue(allZero(password));
    }

    @Test
    void aWrongPasswordIsRefusedByTheServerAndNoKeyIsShown() {
        serverHas(2, passwordSlot);
        unlockWithPassword();
        stub.on("PUT", "/v1/vault/slots", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        CompletionException e = assertThrows(CompletionException.class,
                () -> vault.createRecoveryKey(session, "not the password at all".toCharArray()).join());
        assertEquals(Kind.INVALID_CREDENTIALS, ((ApiException) e.getCause()).kind());
        assertEquals(2, cache.load(USER_ID).orElseThrow().revision(), "nothing changed locally");
    }

    @Test
    void slotsThatChangedOnAnotherComputerAreReportedAsAConflict() {
        serverHas(2, passwordSlot);
        unlockWithPassword();
        stub.on("PUT", "/v1/vault/slots", Reply.json(409, "{\"ok\":false,\"error\":\"vault_conflict\"}"));
        CompletionException e = assertThrows(CompletionException.class,
                () -> vault.createRecoveryKey(session, PASSWORD.toCharArray()).join());
        assertEquals(Kind.VAULT_CONFLICT, ((ApiException) e.getCause()).kind());
    }

    @Test
    void hasRecoveryKeyReflectsTheSlots() {
        serverHas(2, passwordSlot);
        assertFalse(vault.hasRecoveryKey(session).join());
        try (RecoveryKey key = RecoveryKey.generate()) {
            serverHas(3, passwordSlot, recoverySlotFor(key));
            assertTrue(vault.hasRecoveryKey(session).join());
        }
    }

    // ------------------------------------------------------------------ opening with one

    @Test
    void theRecoveryKeyOpensTheVaultInAnyCaseAndWithoutDashes() {
        try (RecoveryKey key = RecoveryKey.generate()) {
            serverHas(4, passwordSlot, recoverySlotFor(key));
            String sloppy = key.display().toLowerCase().replace("-", " ");

            vault.unlockWithRecoveryKey(session, sloppy).join();

            assertTrue(vault.isUnlockedFor(USER_ID));
            assertArrayEquals(vaultKey.copyBytes(), vault.unlockedFor(USER_ID).key().copyBytes());
            assertEquals(1, vault.unlockedFor(USER_ID).keyVersion());
            assertEquals(4, cache.load(USER_ID).orElseThrow().revision());
            for (StubServer.Seen r : stub.requests()) {
                assertFalse(r.body().contains(key.display().replace("-", "")), "the key is never sent");
            }
        }
    }

    @Test
    void aWellFormedKeyThatIsNotTheRightOneOpensNothingAndIsCounted() {
        try (RecoveryKey key = RecoveryKey.generate(); RecoveryKey other = RecoveryKey.generate()) {
            serverHas(4, passwordSlot, recoverySlotFor(key));
            for (int i = 0; i < 3; i++) {
                CompletionException e = assertThrows(CompletionException.class,
                        () -> vault.unlockWithRecoveryKey(session, other.display()).join());
                assertEquals(VaultException.Kind.AUTHENTICATION_FAILED, assertInstanceOf(VaultException.class, e.getCause()).kind());
            }
            assertFalse(vault.isUnlockedFor(USER_ID));
            CompletionException slow = assertThrows(CompletionException.class,
                    () -> vault.unlockWithRecoveryKey(session, key.display()).join());
            assertInstanceOf(VaultService.TooManyAttemptsException.class, slow.getCause());
            clock[0] += 3_000;
            vault.unlockWithRecoveryKey(session, key.display()).join();
            assertTrue(vault.isUnlockedFor(USER_ID));
        }
    }

    @Test
    void aTypingMistakeIsNeitherSentNorCounted() {
        try (RecoveryKey key = RecoveryKey.generate()) {
            serverHas(4, passwordSlot, recoverySlotFor(key));
            String text = key.display();
            String typo = (text.charAt(0) == '2' ? "3" : "2") + text.substring(1);
            for (int i = 0; i < 6; i++) {
                CompletionException e = assertThrows(CompletionException.class, () -> vault.unlockWithRecoveryKey(session, typo).join());
                assertEquals(VaultException.Kind.MALFORMED, assertInstanceOf(VaultException.class, e.getCause()).kind());
            }
            assertTrue(stub.requests().isEmpty(), "nothing was sent");
            vault.unlockWithRecoveryKey(session, text).join();
            assertTrue(vault.isUnlockedFor(USER_ID), "and the right key works at once, with no waiting");
        }
    }

    @Test
    void anAccountWithNoRecoverySlotSaysSo() {
        serverHas(4, passwordSlot);
        try (RecoveryKey key = RecoveryKey.generate()) {
            CompletionException e = assertThrows(CompletionException.class, () -> vault.unlockWithRecoveryKey(session, key.display()).join());
            assertEquals(VaultException.Kind.UNSUPPORTED, assertInstanceOf(VaultException.class, e.getCause()).kind());
        }
    }

    @Test
    void anAccountWithoutAVaultSaysSo() {
        stub.on("GET", "/v1/vault/slots", Reply.json(200, slotsJson(0, List.of())));
        try (RecoveryKey key = RecoveryKey.generate()) {
            CompletionException e = assertThrows(CompletionException.class, () -> vault.unlockWithRecoveryKey(session, key.display()).join());
            assertInstanceOf(VaultService.NoVaultException.class, e.getCause());
        }
    }

    @Test
    void withoutTheServerTheLocalCopyOpensTheVaultWithTheKey() {
        try (RecoveryKey key = RecoveryKey.generate()) {
            serverHas(4, passwordSlot, recoverySlotFor(key));
            unlockWithPassword(); // saves the local copy
            vault.lock();
            stub.on("POST", "/v1/auth/prelogin", Reply.json(503, "{\"ok\":false,\"error\":\"unavailable\"}"));
            vault.unlockWithRecoveryKey(session, key.display()).join();
            assertTrue(vault.isUnlockedFor(USER_ID));
        }
    }
}
