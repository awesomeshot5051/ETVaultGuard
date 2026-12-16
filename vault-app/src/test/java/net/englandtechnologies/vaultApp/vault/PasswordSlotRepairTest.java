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
import net.englandtechnologies.vaultApp.api.InstallBinding;
import net.englandtechnologies.vaultApp.api.KdfGuard;
import net.englandtechnologies.vaultApp.api.SchemePins;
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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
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
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Repairing the password slot of an open vault: the account's password was reset, or the vault password was forgotten, so the password
 * slot is wrapped for a password that is not the account's. The vault is opened with the recovery key and the current password is
 * wrapped around the same vault key. A stub server records what the client really sends. What matters: the old slots are copied and the
 * copy verified before anything is sent, every other slot is carried unchanged, a slot that cannot be read is never replaced, nothing
 * secret travels, and a wrong password changes nothing.
 */
class PasswordSlotRepairTest {

    private static final String USER_ID = "11111111-2222-3333-4444-555555555555";
    private static final UUID USER = UUID.fromString(USER_ID);
    private static final String PASSWORD = "correct horse battery staple";
    private static final String OLD_PASSWORD = "the password it used to have";
    private static final String VECTOR_KEY = "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8";
    private static final KdfParameters CHEAP = new KdfParameters(1, 8192, 1);
    private static final String PRELOGIN = "{\"kdf\":\"argon2id\",\"salt\":\"AAECAwQFBgcICQoLDA0ODw\","
            + "\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final String CHALLENGE = Base64.getUrlEncoder().withoutPadding().encodeToString(range(32));
    private static final String REAUTH_BEGIN = "{\"ok\":true,\"scheme\":\"sig\",\"version\":1,\"serverId\":\"localhost\",\"username\":\"bob\","
            + "\"challenge\":\"" + CHALLENGE + "\",\"expiresInSeconds\":60,\"kdf\":\"argon2id\",\"salt\":\"AAECAwQFBgcICQoLDA0ODw\","
            + "\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"kdfVersion\":1}";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @TempDir Path dir;
    StubServer stub;
    ExecutorService crypto;
    VaultCache cache;
    VaultService vault;
    ApiClient client;
    Session session;
    VaultKey vaultKey;
    RecoveryKey recoveryKey;
    KeySlot oldPasswordSlot;
    KeySlot recoverySlot;
    /** The slots the stub serves, as the server's latest JSON; a put replaces it. */
    final AtomicReference<String> served = new AtomicReference<>();
    long[] clock = {1_000_000};

    private static byte[] range(int n) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) {
            b[i] = (byte) i;
        }
        return b;
    }

    @BeforeEach
    void start() throws Exception {
        stub = new StubServer();
        crypto = Executors.newSingleThreadExecutor();
        cache = new VaultCache(dir.resolve("cache"));
        client = new ApiClient(config());
        vault = newVault(client);
        session = new Session("T".repeat(43), new UserInfo(USER_ID, "bob", "Bob", false, Role.USER, false),
                Instant.now().plusSeconds(3600), Duration.ofMinutes(15), List.of("files.manage"));
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        stub.handle("GET", "/v1/vault/slots", seen -> Reply.json(200, served.get()));
        vaultKey = VaultKey.generate();
        recoveryKey = RecoveryKey.generate();
        oldPasswordSlot = passwordSlotFor(OLD_PASSWORD);
        recoverySlot = KeyWrapper.wrapRecovery(USER, recoveryKey, vaultKey, 1);
    }

    @AfterEach
    void stop() throws Exception {
        vault.lock();
        vaultKey.close();
        recoveryKey.close();
        crypto.shutdownNow();
        stub.close();
    }

    private AppConfig config() {
        return AppConfig.of(stub.url(), Duration.ofSeconds(10), Duration.ofSeconds(10), stub.certificate());
    }

    private VaultService newVault(ApiClient api) {
        return new VaultService(api, new VaultApi(api), cache, crypto, dir.resolve("vaults"), dir.resolve("scratch"),
                new UnlockThrottle(() -> clock[0]));
    }

    private KeySlot passwordSlotFor(String password) {
        byte[] salt = range(16);
        try (DerivedKeys keys = ClientKeyDerivation.derive(password.toCharArray(), salt, CHEAP)) {
            byte[] enc = keys.encKeyCopy();
            try {
                return KeyWrapper.wrapPassword(USER, enc, vaultKey, 1);
            } finally {
                Arrays.fill(enc, (byte) 0);
            }
        }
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
        served.set(slotsJson(revision, List.of(slots)));
    }

    /** A server that keeps what is put to it and serves it from then on, one revision up. */
    private void serverStoresPuts(int revisionAfter) {
        stub.handle("PUT", "/v1/vault/slots", seen -> {
            List<KeySlot> stored = new ArrayList<>();
            for (JsonNode s : JSON.readTree(seen.body()).path("slots")) {
                stored.add(parseSlot(s));
            }
            served.set(slotsJson(revisionAfter, stored));
            return Reply.json(200, served.get());
        });
    }

    private List<StubServer.Seen> puts() {
        return stub.requests().stream().filter(r -> r.method().equals("PUT")).toList();
    }

    private void openWithRecoveryKey() {
        vault.unlockWithRecoveryKey(session, recoveryKey.display()).join();
        assertTrue(vault.isUnlockedFor(USER_ID));
    }

    private List<Path> backups() throws IOException {
        Path folder = dir.resolve("cache").resolve(USER_ID);
        if (!Files.isDirectory(folder)) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(folder)) {
            return files.filter(p -> p.getFileName().toString().startsWith("slots-before-repair-")).toList();
        }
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

    // ------------------------------------------------------------------ the repair

    @Test
    void theCurrentPasswordIsWrappedAroundTheSameKeyAndEveryOtherSlotIsKept() throws Exception {
        KeySlot device = new KeySlot(UUID.randomUUID(), SlotType.DEVICE, 1, 0, 1, oldPasswordSlot.wrapped());
        serverHas(4, oldPasswordSlot, recoverySlot, device);
        serverStoresPuts(5);
        openWithRecoveryKey();
        char[] password = PASSWORD.toCharArray();

        boolean changed = vault.repairPasswordSlot(session, password).join();

        assertTrue(changed);
        assertEquals(1, puts().size());
        JsonNode body = JSON.readTree(puts().get(0).body());
        assertEquals(VECTOR_KEY, body.path("currentAuthKey").asString(), "the proof of the account's current password");
        assertEquals(4, body.path("expectedRevision").asInt(), "the revision that was read");
        assertEquals(3, body.path("slots").size());
        KeySlot sentPassword = parseSlot(body.path("slots").get(0));
        assertEquals(SlotType.PASSWORD, sentPassword.type());
        assertNotEquals(oldPasswordSlot.slotId(), sentPassword.slotId(), "a new slot, not the old one");
        assertEquals(recoverySlot, parseSlot(body.path("slots").get(1)), "the recovery slot is carried unchanged");
        assertEquals(device, parseSlot(body.path("slots").get(2)), "so is every other slot");
        for (JsonNode s : body.path("slots")) {
            assertNotEquals(oldPasswordSlot.slotId().toString(), s.path("slotId").asString(), "the old password slot is gone");
        }

        // The new slot opens with the current password and holds the vault key that was open.
        try (DerivedKeys keys = ClientKeyDerivation.derive(PASSWORD.toCharArray(), range(16), CHEAP)) {
            byte[] enc = keys.encKeyCopy();
            try (VaultKey opened = KeyWrapper.unwrap(USER, enc, sentPassword)) {
                assertArrayEquals(vaultKey.copyBytes(), opened.copyBytes());
            }
        }
        assertTrue(allZero(password));
        assertTrue(vault.isUnlockedFor(USER_ID), "repairing does not lock the vault");
        assertEquals(5, cache.load(USER_ID).orElseThrow().revision(), "the local copy follows the new revision");
    }

    @Test
    void afterTheRepairThePasswordAloneOpensTheVaultAndTheRecoveryKeyStillDoes() {
        serverHas(4, oldPasswordSlot, recoverySlot);
        serverStoresPuts(5);
        openWithRecoveryKey();
        vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join();

        vault.lock();
        vault.unlock(session, PASSWORD.toCharArray()).join();
        assertArrayEquals(vaultKey.copyBytes(), vault.unlockedFor(USER_ID).key().copyBytes());

        vault.lock();
        vault.unlockWithRecoveryKey(session, recoveryKey.display()).join();
        assertArrayEquals(vaultKey.copyBytes(), vault.unlockedFor(USER_ID).key().copyBytes());
    }

    @Test
    void theOldSlotsAreCopiedAndTheCopyIsInTheFolderBeforeAnythingIsSent() throws Exception {
        serverHas(4, oldPasswordSlot, recoverySlot);
        serverStoresPuts(5);
        openWithRecoveryKey();

        vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join();

        List<Path> copies = backups();
        assertEquals(1, copies.size());
        JsonNode copy = JSON.readTree(Files.readString(copies.get(0)));
        assertEquals(USER_ID, copy.path("userId").asString());
        assertEquals(4, copy.path("revision").asInt(), "the revision that was replaced");
        assertEquals(2, copy.path("slots").size());
        List<String> ids = new ArrayList<>();
        copy.path("slots").forEach(s -> ids.add(s.path("slotId").asString()));
        assertTrue(ids.contains(oldPasswordSlot.slotId().toString()), "the old password slot is in the copy");
        assertTrue(ids.contains(recoverySlot.slotId().toString()));
        for (JsonNode s : copy.path("slots")) {
            if (s.path("slotId").asString().equals(oldPasswordSlot.slotId().toString())) {
                assertEquals(oldPasswordSlot, parseSlot(s), "the copy holds the old slot exactly as it was");
            }
        }
        if (Files.getFileStore(copies.get(0)).supportsFileAttributeView("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(copies.get(0))));
        }
    }

    @Test
    void nothingSecretTravels() {
        serverHas(4, oldPasswordSlot, recoverySlot);
        serverStoresPuts(5);
        openWithRecoveryKey();
        vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join();

        String vaultBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(vaultKey.copyBytes());
        String recoveryBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(recoveryKey.copyBytes());
        byte[] enc;
        try (DerivedKeys keys = ClientKeyDerivation.derive(PASSWORD.toCharArray(), range(16), CHEAP)) {
            enc = keys.encKeyCopy();
        }
        String encBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(enc);
        for (StubServer.Seen r : stub.requests()) {
            assertFalse(r.body().contains("correct horse"), r.body());
            assertFalse(r.body().contains(vaultBase64), "the vault key is never sent in the clear");
            assertFalse(r.body().contains(recoveryBase64), "the recovery key is never sent");
            assertFalse(r.body().contains(recoveryKey.display().replace("-", "")), "nor its text");
            assertFalse(r.body().contains(encBase64), "encKey is never sent");
        }
    }

    // ------------------------------------------------------------------ nothing to repair, and refusals

    @Test
    void aPasswordThatAlreadyOpensTheVaultChangesNothingAndMakesNoCopy() throws Exception {
        serverHas(4, passwordSlotFor(PASSWORD), recoverySlot);
        openWithRecoveryKey();

        boolean changed = vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join();

        assertFalse(changed);
        assertTrue(puts().isEmpty(), "no request that changes anything");
        assertTrue(backups().isEmpty());
    }

    @Test
    void aWrongPasswordIsRefusedByTheServerAndNothingChanges() {
        serverHas(4, oldPasswordSlot, recoverySlot);
        openWithRecoveryKey();
        stub.on("PUT", "/v1/vault/slots", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        char[] typo = "a password with a typing mistake".toCharArray();

        CompletionException e = assertThrows(CompletionException.class, () -> vault.repairPasswordSlot(session, typo).join());

        assertEquals(Kind.INVALID_CREDENTIALS, ((ApiException) e.getCause()).kind());
        assertEquals(4, cache.load(USER_ID).orElseThrow().revision(), "the local copy did not move");
        assertTrue(vault.isUnlockedFor(USER_ID));
        assertTrue(allZero(typo));
    }

    @Test
    void aConflictAtTheServerIsReported() {
        serverHas(4, oldPasswordSlot, recoverySlot);
        openWithRecoveryKey();
        stub.on("PUT", "/v1/vault/slots", Reply.json(409, "{\"ok\":false,\"error\":\"vault_conflict\"}"));
        CompletionException e = assertThrows(CompletionException.class, () -> vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join());
        assertEquals(Kind.VAULT_CONFLICT, ((ApiException) e.getCause()).kind());
    }

    @Test
    void aLockedVaultCannotBeRepairedAndNothingIsSent() {
        serverHas(4, oldPasswordSlot, recoverySlot);
        char[] password = PASSWORD.toCharArray();
        CompletionException e = assertThrows(CompletionException.class, () -> vault.repairPasswordSlot(session, password).join());
        assertInstanceOf(IllegalStateException.class, e.getCause());
        assertTrue(stub.requests().isEmpty());
        assertTrue(allZero(password));
    }

    @Test
    void anAccountWithoutAVaultSaysSo() {
        serverHas(4, oldPasswordSlot, recoverySlot);
        openWithRecoveryKey();
        served.set(slotsJson(0, List.of()));
        CompletionException e = assertThrows(CompletionException.class, () -> vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join());
        assertInstanceOf(VaultService.NoVaultException.class, e.getCause());
        assertTrue(puts().isEmpty());
    }

    @Test
    void aPasswordSlotThisVersionCannotReadIsNeverReplaced() throws Exception {
        KeySlot newer = new KeySlot(UUID.randomUUID(), SlotType.PASSWORD, 2, 0, 1, oldPasswordSlot.wrapped());
        serverHas(4, newer, recoverySlot);
        openWithRecoveryKey();

        CompletionException e = assertThrows(CompletionException.class, () -> vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join());

        assertEquals(VaultException.Kind.UNSUPPORTED, assertInstanceOf(VaultException.class, e.getCause()).kind());
        assertTrue(puts().isEmpty());
        assertTrue(backups().isEmpty());
    }

    @Test
    void slotsOfAnotherVaultKeyGenerationAreAConflictAndNothingIsSent() throws Exception {
        KeySlot other = new KeySlot(UUID.randomUUID(), SlotType.DEVICE, 1, 0, 2, oldPasswordSlot.wrapped());
        serverHas(4, oldPasswordSlot, recoverySlot);
        openWithRecoveryKey();
        serverHas(5, oldPasswordSlot, recoverySlot, other); // the slots changed while the vault was open

        CompletionException e = assertThrows(CompletionException.class, () -> vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join());

        assertEquals(Kind.VAULT_CONFLICT, ((ApiException) e.getCause()).kind());
        assertTrue(puts().isEmpty());
        assertTrue(backups().isEmpty());
    }

    @Test
    void ifTheCopyOfTheOldSlotsCannotBeMadeNothingIsSent() throws Exception {
        serverHas(4, oldPasswordSlot, recoverySlot);
        openWithRecoveryKey();
        Path folder = dir.resolve("cache").resolve(USER_ID);
        assumeTrue(Files.getFileStore(folder).supportsFileAttributeView("posix"));
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("r-x------"));
        try {
            assumeTrue(!Files.isWritable(folder), "running as a user that ignores directory permissions");
            CompletionException e = assertThrows(CompletionException.class,
                    () -> vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join());
            assertInstanceOf(net.englandtechnologies.vaultApp.api.SlotBackupFailedException.class, e.getCause());
            assertTrue(puts().isEmpty(), "the server's slots are untouched when the copy cannot be made");
        } finally {
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        }
    }

    // ------------------------------------------------------------------ an account on the v2 login

    @Test
    void anAccountOnV2ProvesThePasswordWithASignatureAndNeverSendsAnAuthKey() {
        SchemePins pins = SchemePins.inMemory();
        pins.raise("bob", SchemePins.State.V2);
        ApiClient v2Client = new ApiClient(config(), KdfGuard.permissive(), InstallBinding.off(), pins);
        VaultService v2Vault = newVault(v2Client);
        stub.on("POST", "/v2/auth/reauth/begin", Reply.json(200, REAUTH_BEGIN));
        serverHas(4, oldPasswordSlot, recoverySlot);
        serverStoresPuts(5);
        try {
            v2Vault.unlockWithRecoveryKey(session, recoveryKey.display()).join();
            assertTrue(v2Vault.repairPasswordSlot(session, PASSWORD.toCharArray()).join());
            JsonNode body = JSON.readTree(puts().get(0).body());
            assertFalse(body.has("currentAuthKey"), "an account on v2 never sends an auth key");
            assertEquals(CHALLENGE, body.path("reauth").path("challenge").asString());
            assertEquals(86, body.path("reauth").path("signature").asString().length(),
                    "a 64 byte signature in base64url without padding is 86 characters");
        } finally {
            v2Vault.lock();
        }
    }
}
