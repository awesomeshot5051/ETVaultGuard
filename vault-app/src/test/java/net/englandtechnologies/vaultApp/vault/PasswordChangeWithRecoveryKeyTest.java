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
import net.englandtechnologies.vaultApp.api.PasswordService;
import net.englandtechnologies.vaultApp.api.SchemePins;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.api.SlotBackupFailedException;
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
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Changing the password when the current password does not open the vault's password slot (the account's password was reset by an
 * operator, or the vault password was forgotten). Without the recovery key that is a wrong password. With it, the vault key comes from the
 * recovery slot and is wrapped for the new password in the same request. A stub server records what the client really sends.
 */
class PasswordChangeWithRecoveryKeyTest {

    private static final String USER_ID = "11111111-2222-3333-4444-555555555555";
    private static final UUID USER = UUID.fromString(USER_ID);
    /** The account's current password: contract vector 2 (salt 00..0f, t=1 m=8192 p=1), so its auth key is VECTOR_KEY. */
    private static final String CURRENT = "correct horse battery staple";
    private static final String OLD_VAULT_PASSWORD = "the password it used to have";
    private static final String NEXT = "a much better passphrase";
    private static final String VECTOR_KEY = "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8";
    private static final KdfParameters CHEAP = new KdfParameters(1, 8192, 1);
    private static final String PRELOGIN = "{\"kdf\":\"argon2id\",\"salt\":\"AAECAwQFBgcICQoLDA0ODw\","
            + "\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final String DEFAULTS = "{\"kdf\":\"argon2id\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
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
    KeySlot mismatchedPasswordSlot;
    KeySlot recoverySlot;
    final AtomicInteger refreshed = new AtomicInteger();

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
        session = new Session("T".repeat(43), new UserInfo(USER_ID, "bob", "Bob", true, Role.USER, false),
                Instant.now().plusSeconds(3600), Duration.ofMinutes(15), List.of("account.change_password"));
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true,\"revision\":5}"));
        vaultKey = VaultKey.generate();
        recoveryKey = RecoveryKey.generate();
        mismatchedPasswordSlot = passwordSlotFor(OLD_VAULT_PASSWORD);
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
        return new VaultService(api, new VaultApi(api), cache, crypto, dir.resolve("vaults"), dir.resolve("scratch"), new UnlockThrottle());
    }

    private PasswordService service(ApiClient api, VaultService forBackups) {
        return new PasswordService(api, new VaultApi(api), crypto, s -> refreshed.incrementAndGet(),
                (s, salt, params, version, slots) -> forBackups.backUpSlots(s, salt, params, version, slots, "password-change"));
    }

    private PasswordService service() {
        return service(client, vault);
    }

    private KeySlot passwordSlotFor(String password) {
        try (DerivedKeys keys = ClientKeyDerivation.derive(password.toCharArray(), range(16), CHEAP)) {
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
        stub.on("GET", "/v1/vault/slots", Reply.json(200, slotsJson(revision, List.of(slots))));
    }

    private List<StubServer.Seen> posts() {
        return stub.requests().stream().filter(r -> r.path().equals("/v1/auth/change-password")).toList();
    }

    private List<Path> backups() throws IOException {
        Path folder = dir.resolve("cache").resolve(USER_ID);
        if (!Files.isDirectory(folder)) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(folder)) {
            return files.filter(p -> p.getFileName().toString().startsWith("slots-before-password-change-")).toList();
        }
    }

    private static boolean allZero(char[] c) {
        for (char x : c) {
            if (x != 0) {
                return false;
            }
        }
        return true;
    }

    private static VaultKey openWithNewPassword(KeySlot slot, byte[] newSalt) {
        try (DerivedKeys keys = ClientKeyDerivation.derive(NEXT.toCharArray(), newSalt, CHEAP)) {
            byte[] enc = keys.encKeyCopy();
            try {
                return KeyWrapper.unwrap(USER, enc, slot);
            } finally {
                Arrays.fill(enc, (byte) 0);
            }
        }
    }

    // ------------------------------------------------------------------ the recovery key is needed and given

    @Test
    void theVaultKeyComesFromTheRecoverySlotAndIsWrappedForTheNewPassword() throws Exception {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        char[] current = CURRENT.toCharArray();
        char[] next = NEXT.toCharArray();

        service().changePassword(session, current, next, recoveryKey.display()).join();

        assertEquals(1, posts().size());
        JsonNode body = JSON.readTree(posts().get(0).body());
        assertEquals(VECTOR_KEY, body.path("currentAuthKey").asString(), "the account's current password is still what the server checks");
        assertEquals(4, body.path("expectedRevision").asInt());
        KeySlot sent = parseSlot(body.path("vaultSlot"));
        assertEquals(SlotType.PASSWORD, sent.type());
        assertTrue(!sent.slotId().equals(mismatchedPasswordSlot.slotId()), "a new slot, not the old one");
        try (VaultKey opened = openWithNewPassword(sent, Base64.getUrlDecoder().decode(body.path("salt").asString()))) {
            assertArrayEquals(vaultKey.copyBytes(), opened.copyBytes(), "the same vault key, so no file changes");
        }
        assertEquals(1, refreshed.get(), "the local copy is refreshed");
        assertTrue(allZero(current));
        assertTrue(allZero(next));
    }

    @Test
    void theOldSlotsAreCopiedBeforeTheyAreReplaced() throws Exception {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        service().changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join();

        List<Path> copies = backups();
        assertEquals(1, copies.size());
        JsonNode copy = JSON.readTree(Files.readString(copies.get(0)));
        assertEquals(4, copy.path("revision").asInt());
        boolean hasOld = false;
        for (JsonNode s : copy.path("slots")) {
            hasOld |= s.path("slotId").asString().equals(mismatchedPasswordSlot.slotId().toString());
        }
        assertTrue(hasOld, "the old password slot is in the copy");
    }

    @Test
    void theRecoveryKeyAndTheVaultKeyAreNeverSent() {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        service().changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join();

        String recoveryBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(recoveryKey.copyBytes());
        String vaultBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(vaultKey.copyBytes());
        for (StubServer.Seen r : stub.requests()) {
            assertFalse(r.body().contains(recoveryKey.display().replace("-", "")), r.body());
            assertFalse(r.body().contains(recoveryBase64), r.body());
            assertFalse(r.body().contains(vaultBase64), r.body());
            assertFalse(r.body().contains("correct horse"), r.body());
            assertFalse(r.body().contains("a much better"), r.body());
        }
    }

    @Test
    void theRecoverySlotIsNotInTheRequestSoTheServerKeepsItAsItIs() {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        service().changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join();
        JsonNode body = JSON.readTree(posts().get(0).body());
        assertFalse(body.path("vaultSlot").path("type").asString().equals("RECOVERY"));
        assertFalse(body.has("slots"), "only the password slot travels; the server keeps the others");
    }

    // ------------------------------------------------------------------ not needed, not given, not right

    @Test
    void withoutARecoveryKeyAMismatchedSlotIsStillAWrongPasswordAndNothingIsSent() {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        char[] current = CURRENT.toCharArray();
        CompletionException e = assertThrows(CompletionException.class,
                () -> service().changePassword(session, current, NEXT.toCharArray()).join());
        assertEquals(Kind.INVALID_CREDENTIALS, ((ApiException) e.getCause()).kind());
        assertTrue(posts().isEmpty());
        assertTrue(allZero(current));
    }

    @Test
    void aRecoveryKeyIsNotUsedWhenThePasswordSlotOpensWithTheCurrentPassword() throws Exception {
        serverHas(4, passwordSlotFor(CURRENT), recoverySlot);
        service().changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join();

        assertEquals(1, posts().size());
        JsonNode body = JSON.readTree(posts().get(0).body());
        try (VaultKey opened = openWithNewPassword(parseSlot(body.path("vaultSlot")), Base64.getUrlDecoder().decode(body.path("salt").asString()))) {
            assertArrayEquals(vaultKey.copyBytes(), opened.copyBytes());
        }
        assertTrue(backups().isEmpty(), "the ordinary change needs no copy");
    }

    @Test
    void aTypingMistakeInTheKeyStopsBeforeAnythingIsSentAndWipesThePasswords() {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        String text = recoveryKey.display();
        String typo = (text.charAt(0) == '2' ? "3" : "2") + text.substring(1);
        char[] current = CURRENT.toCharArray();
        char[] next = NEXT.toCharArray();

        CompletionException e = assertThrows(CompletionException.class, () -> service().changePassword(session, current, next, typo).join());

        assertEquals(VaultException.Kind.MALFORMED, assertInstanceOf(VaultException.class, e.getCause()).kind());
        assertTrue(stub.requests().isEmpty(), "not even the slots were asked for");
        assertTrue(allZero(current));
        assertTrue(allZero(next));
    }

    @Test
    void aWellFormedKeyThatIsNotTheRightOneChangesNothing() throws Exception {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        try (RecoveryKey other = RecoveryKey.generate()) {
            CompletionException e = assertThrows(CompletionException.class,
                    () -> service().changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), other.display()).join());
            assertEquals(VaultException.Kind.AUTHENTICATION_FAILED, assertInstanceOf(VaultException.class, e.getCause()).kind());
        }
        assertTrue(posts().isEmpty());
        assertTrue(backups().isEmpty(), "nothing was replaced, so nothing was copied");
    }

    @Test
    void aVaultWithoutARecoverySlotSaysSoAndChangesNothing() {
        serverHas(4, mismatchedPasswordSlot);
        CompletionException e = assertThrows(CompletionException.class,
                () -> service().changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join());
        assertEquals(VaultException.Kind.UNSUPPORTED, assertInstanceOf(VaultException.class, e.getCause()).kind());
        assertTrue(posts().isEmpty());
    }

    @Test
    void aPasswordSlotThisVersionCannotReadIsNeverReplaced() throws Exception {
        KeySlot newer = new KeySlot(UUID.randomUUID(), SlotType.PASSWORD, 2, 0, 1, mismatchedPasswordSlot.wrapped());
        serverHas(4, newer, recoverySlot);
        CompletionException e = assertThrows(CompletionException.class,
                () -> service().changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join());
        assertEquals(VaultException.Kind.UNSUPPORTED, assertInstanceOf(VaultException.class, e.getCause()).kind());
        assertTrue(posts().isEmpty());
        assertTrue(backups().isEmpty());
    }

    @Test
    void slotsOfDifferentVaultKeyGenerationsAreAConflictAndNothingIsSent() throws Exception {
        KeySlot other = new KeySlot(UUID.randomUUID(), SlotType.DEVICE, 1, 0, 2, mismatchedPasswordSlot.wrapped());
        serverHas(4, mismatchedPasswordSlot, recoverySlot, other);
        CompletionException e = assertThrows(CompletionException.class,
                () -> service().changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join());
        assertEquals(Kind.VAULT_CONFLICT, ((ApiException) e.getCause()).kind());
        assertTrue(posts().isEmpty());
        assertTrue(backups().isEmpty());
    }

    @Test
    void ifTheCopyCannotBeMadeNothingIsSent() throws Exception {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        Path folder = dir.resolve("cache").resolve(USER_ID);
        Files.createDirectories(folder);
        assumeTrue(Files.getFileStore(folder).supportsFileAttributeView("posix"));
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("r-x------"));
        try {
            assumeTrue(!Files.isWritable(folder), "running as a user that ignores directory permissions");
            CompletionException e = assertThrows(CompletionException.class,
                    () -> service().changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join());
            assertInstanceOf(SlotBackupFailedException.class, e.getCause());
            assertTrue(posts().isEmpty(), "the server's slots are untouched when the copy cannot be made");
        } finally {
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        }
    }

    @Test
    void aServiceWithoutAWayToCopyTheSlotsRefusesTheRecoveryPath() {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        PasswordService noBackup = new PasswordService(client, new VaultApi(client), crypto, s -> { });
        CompletionException e = assertThrows(CompletionException.class,
                () -> noBackup.changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join());
        assertInstanceOf(SlotBackupFailedException.class, e.getCause());
        assertTrue(posts().isEmpty());
    }

    @Test
    void ifTheServerRefusesTheCurrentPasswordEverythingStaysAsItWas() throws Exception {
        serverHas(4, mismatchedPasswordSlot, recoverySlot);
        stub.on("POST", "/v1/auth/change-password", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        CompletionException e = assertThrows(CompletionException.class,
                () -> service().changePassword(session, "a password typed wrongly".toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join());
        assertEquals(Kind.INVALID_CREDENTIALS, ((ApiException) e.getCause()).kind());
        assertEquals(0, refreshed.get(), "the local copy was not refreshed");
    }

    // ------------------------------------------------------------------ an account on the v2 login

    @Test
    void anAccountOnV2SignsTheProofAndTakesTheVaultKeyFromTheRecoverySlot() throws Exception {
        SchemePins pins = SchemePins.inMemory();
        pins.raise("bob", SchemePins.State.V2);
        ApiClient v2Client = new ApiClient(config(), KdfGuard.permissive(), InstallBinding.off(), pins);
        stub.on("POST", "/v2/auth/reauth/begin", Reply.json(200, REAUTH_BEGIN));
        serverHas(4, mismatchedPasswordSlot, recoverySlot);

        service(v2Client, newVault(v2Client)).changePassword(session, CURRENT.toCharArray(), NEXT.toCharArray(), recoveryKey.display()).join();

        JsonNode body = JSON.readTree(posts().get(0).body());
        assertFalse(body.has("currentAuthKey"), "an account on v2 never sends an auth key");
        assertEquals(CHALLENGE, body.path("reauth").path("challenge").asString());
        assertTrue(body.has("newPublicKey"));
        try (VaultKey opened = openWithNewPassword(parseSlot(body.path("vaultSlot")), Base64.getUrlDecoder().decode(body.path("salt").asString()))) {
            assertArrayEquals(vaultKey.copyBytes(), opened.copyBytes());
        }
        assertEquals(1, backups().size());
    }
}
