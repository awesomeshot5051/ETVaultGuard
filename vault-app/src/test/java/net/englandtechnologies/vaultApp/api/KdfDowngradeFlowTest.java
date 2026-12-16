package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.KdfPolicy;
import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.ApiModels.UserInfo;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.config.AppConfig;
import net.englandtechnologies.vaultApp.vault.UnlockThrottle;
import net.englandtechnologies.vaultApp.vault.VaultCache;
import net.englandtechnologies.vaultApp.vault.VaultService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A hijacked server tries to make the client protect the password cheaply. The point of every test here: the client
 * refuses <em>before</em> deriving anything, so the server never receives a key derived with the weak settings.
 */
class KdfDowngradeFlowTest {

    private static final String SALT = "AAECAwQFBgcICQoLDA0ODw";
    private static final String USER_ID = "11111111-2222-3333-4444-555555555555";
    private static final String LOGIN_OK = "{\"ok\":true,\"token\":\"" + "T".repeat(43) + "\",\"expiresAt\":4102444800000,"
            + "\"idleTimeoutSeconds\":900,\"user\":{\"id\":\"" + USER_ID + "\",\"username\":\"bob\",\"displayName\":\"Bob\","
            + "\"mustChangePassword\":false,\"role\":\"USER\"},\"allowedActions\":[\"files.manage\"]}";
    /** The floor used here is cheaper than production so the tests run quickly. */
    private static final KdfPolicy FLOOR = new KdfPolicy(2, 16384, Set.of(1));

    @TempDir Path dir;
    StubServer stub;
    ApiClient client;
    KdfGuard guard;
    KdfPins pins;
    ExecutorService crypto;

    @BeforeEach
    void start() throws Exception {
        stub = new StubServer();
        pins = new KdfPins(dir.resolve("kdf-pins.json"));
        guard = new KdfGuard(FLOOR, pins, stub.url());
        client = new ApiClient(AppConfig.of(stub.url(), Duration.ofSeconds(10), Duration.ofSeconds(10), stub.certificate()), guard);
        crypto = Executors.newSingleThreadExecutor();
    }

    @AfterEach
    void stop() throws Exception {
        crypto.shutdownNow();
        stub.close();
    }

    private static String prelogin(int iterations, int memoryKiB, int lanes) {
        return "{\"kdf\":\"argon2id\",\"salt\":\"" + SALT + "\",\"iterations\":" + iterations + ",\"memoryKiB\":" + memoryKiB
                + ",\"parallelism\":" + lanes + ",\"version\":1}";
    }

    private static String defaults(int iterations, int memoryKiB, int lanes) {
        return "{\"kdf\":\"argon2id\",\"iterations\":" + iterations + ",\"memoryKiB\":" + memoryKiB + ",\"parallelism\":" + lanes
                + ",\"version\":1}";
    }

    private int requestsTo(String path) {
        return (int) stub.requests().stream().filter(r -> r.path().equals(path)).count();
    }

    private static KdfRejectedException rejection(Throwable error) {
        Throwable cause = error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
        return assertInstanceOf(KdfRejectedException.class, cause);
    }

    private static boolean allZero(char[] c) {
        for (char x : c) {
            if (x != 0) {
                return false;
            }
        }
        return true;
    }

    private Session session() {
        return new Session("T".repeat(43), new UserInfo(USER_ID, "bob", "Bob", false, Role.USER, false),
                Instant.now().plusSeconds(3600), Duration.ofMinutes(15), List.of("files.manage"));
    }

    // ------------------------------------------------------------------ signing in

    @Test
    void aServerAskingForCheapSettingsGetsNothingBecauseNoKeyIsDerived() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(1, 8192, 1)));
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        char[] password = "correct horse battery staple".toCharArray();

        CompletionException e = assertThrows(CompletionException.class, () -> new LoginService(client, crypto).login("bob", password).join());

        KdfRejectedException rejected = rejection(e);
        assertEquals(KdfRejectedException.Reason.BELOW_FLOOR, rejected.reason());
        assertEquals(Kind.KDF_REJECTED, rejected.kind());
        assertEquals(1, requestsTo("/v1/auth/prelogin"));
        assertEquals(0, requestsTo("/v1/auth/login"), "the weakly derived key was never sent");
        assertTrue(allZero(password), "the password array is wiped on this path too");
        assertTrue(pins.get(KdfPins.key(stub.url(), "bob")).isEmpty(), "a refused answer is never remembered");
    }

    @Test
    void aDamagedPinFileRefusesTheSignInBeforeAnyKeyIsDerivedUntilTheRecordIsReset() throws Exception {
        pins.put(KdfPins.key(stub.url(), "bob"), new KdfPins.Pin(4, 131072, 4, 1));
        java.nio.file.Files.writeString(dir.resolve("kdf-pins.json"), "{ cut short");
        KdfPins damagedPins = new KdfPins(dir.resolve("kdf-pins.json"));
        ApiClient damagedClient = new ApiClient(AppConfig.of(stub.url(), Duration.ofSeconds(10), Duration.ofSeconds(10), stub.certificate()),
                new KdfGuard(FLOOR, damagedPins, stub.url()));
        LoginService service = new LoginService(damagedClient, crypto);
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(2, 16384, 1)));  // weaker than the pin that was lost
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        char[] password = "correct horse battery staple".toCharArray();

        CompletionException e = assertThrows(CompletionException.class, () -> service.login("bob", password).join());

        assertEquals(Kind.KDF_PINS_DAMAGED, assertInstanceOf(ApiException.class, e.getCause()).kind());
        assertEquals(0, requestsTo("/v1/auth/login"), "nothing derived from the password was sent");
        assertTrue(allZero(password));
        assertEquals("{ cut short", java.nio.file.Files.readString(dir.resolve("kdf-pins.json")), "the damaged file is kept as it was");

        service.resetKdfPins();
        service.login("bob", "correct horse battery staple".toCharArray()).join();
        assertEquals(1, requestsTo("/v1/auth/login"), "after the explicit reset the sign-in goes through, checked against the floor");
    }

    @Test
    void anUnknownSchemeIsRefusedBeforeAnyKeyIsDerived() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(3, 65536, 4).replace("\"version\":1", "\"version\":2")));
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        CompletionException e = assertThrows(CompletionException.class,
                () -> new LoginService(client, crypto).login("bob", "correct horse battery staple".toCharArray()).join());
        assertEquals(KdfRejectedException.Reason.UNKNOWN_VERSION, rejection(e).reason());
        assertEquals(0, requestsTo("/v1/auth/login"));
    }

    @Test
    void goodSettingsSignInAndAreRememberedOnlyAfterTheServerAcceptedTheKey() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(3, 32768, 1)));
        stub.on("POST", "/v1/auth/login", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        assertThrows(CompletionException.class, () -> new LoginService(client, crypto).login("bob", "wrong password here".toCharArray()).join());
        assertTrue(pins.get(KdfPins.key(stub.url(), "bob")).isEmpty(), "a failed sign-in proves nothing about the settings");

        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        new LoginService(client, crypto).login("bob", "correct horse battery staple".toCharArray()).join();
        KdfPins.Pin pin = pins.get(KdfPins.key(stub.url(), "Bob ")).orElseThrow();
        assertEquals(3, pin.iterations());
        assertEquals(32768, pin.memoryKiB());
    }

    @Test
    void aLaterDowngradeIsStoppedAndNothingIsSent() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(3, 32768, 1)));
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        new LoginService(client, crypto).login("bob", "correct horse battery staple".toCharArray()).join();
        assertEquals(1, requestsTo("/v1/auth/login"));

        // The server now asks for less: still above the floor, so only the pin can catch it.
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(2, 16384, 1)));
        char[] password = "correct horse battery staple".toCharArray();
        CompletionException e = assertThrows(CompletionException.class, () -> new LoginService(client, crypto).login("bob", password).join());

        KdfRejectedException rejected = rejection(e);
        assertEquals(KdfRejectedException.Reason.WEAKER_THAN_PINNED, rejected.reason());
        assertEquals(new KdfParameters(3, 32768, 1), rejected.pinned());
        assertEquals(new KdfParameters(2, 16384, 1), rejected.offered());
        assertEquals(1, requestsTo("/v1/auth/login"), "no second login request: nothing derived with the weaker settings left the machine");
        assertTrue(allZero(password));
    }

    @Test
    void thePersonCanAcceptTheWeakerSettingsOnPurposeAndThenSignInAgain() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(3, 32768, 1)));
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        LoginService login = new LoginService(client, crypto);
        login.login("bob", "correct horse battery staple".toCharArray()).join();
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(2, 16384, 1)));
        CompletionException e = assertThrows(CompletionException.class, () -> login.login("bob", "correct horse battery staple".toCharArray()).join());

        login.acceptWeakerSettings(rejection(e));
        login.login("bob", "correct horse battery staple".toCharArray()).join();

        assertEquals(2, requestsTo("/v1/auth/login"));
        assertEquals(2, pins.get(KdfPins.key(stub.url(), "bob")).orElseThrow().iterations(), "the pin follows the person's decision");
    }

    @Test
    void acceptingCannotBeUsedToGetBelowTheFloor() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(1, 8192, 1)));
        LoginService login = new LoginService(client, crypto);
        CompletionException e = assertThrows(CompletionException.class, () -> login.login("bob", "correct horse battery staple".toCharArray()).join());
        login.acceptWeakerSettings(rejection(e)); // not a pin-based refusal, so nothing is accepted
        assertThrows(CompletionException.class, () -> login.login("bob", "correct horse battery staple".toCharArray()).join());
        assertEquals(0, requestsTo("/v1/auth/login"));
    }

    @Test
    void strongerSettingsAreAcceptedAndRaiseThePin() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(3, 32768, 1)));
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        new LoginService(client, crypto).login("bob", "correct horse battery staple".toCharArray()).join();
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(4, 65536, 2)));
        new LoginService(client, crypto).login("bob", "correct horse battery staple".toCharArray()).join();
        KdfPins.Pin pin = pins.get(KdfPins.key(stub.url(), "bob")).orElseThrow();
        assertEquals(4, pin.iterations());
        assertEquals(65536, pin.memoryKiB());
    }

    // ------------------------------------------------------------------ a new password and a new account

    @Test
    void aPasswordChangeNeverUsesWeakerSettingsThanTheAccountHas() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(3, 32768, 1)));
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        new LoginService(client, crypto).login("bob", "correct horse battery staple".toCharArray()).join();

        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, defaults(2, 16384, 1)));
        stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true}"));
        char[] current = "correct horse battery staple".toCharArray();
        char[] next = "a much better passphrase 9".toCharArray();

        CompletionException e = assertThrows(CompletionException.class,
                () -> new PasswordService(client, crypto).changePassword(session(), current, next).join());

        assertEquals(KdfRejectedException.Reason.WEAKER_THAN_PINNED, rejection(e).reason());
        assertEquals(0, requestsTo("/v1/auth/change-password"), "the new key was never derived, let alone sent");
        assertTrue(allZero(current));
        assertTrue(allZero(next));
    }

    @Test
    void aPasswordChangeBelowTheFloorIsRefusedEvenForAFirstContact() {
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, defaults(1, 8192, 1)));
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(3, 32768, 1)));
        stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true}"));
        CompletionException e = assertThrows(CompletionException.class,
                () -> new PasswordService(client, crypto).changePassword(session(), "correct horse battery staple".toCharArray(),
                        "a much better passphrase 9".toCharArray()).join());
        assertEquals(KdfRejectedException.Reason.BELOW_FLOOR, rejection(e).reason());
        assertEquals(0, requestsTo("/v1/auth/change-password"));
    }

    @Test
    void aSuccessfulPasswordChangeMovesThePinToTheNewSettings() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(3, 32768, 1)));
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, defaults(4, 65536, 2)));
        stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true}"));
        new PasswordService(client, crypto).changePassword(session(), "correct horse battery staple".toCharArray(),
                "a much better passphrase 9".toCharArray()).join();
        assertEquals(4, pins.get(KdfPins.key(stub.url(), "bob")).orElseThrow().iterations());
    }

    @Test
    void registeringWithWeakDefaultsIsRefusedAndNothingIsSent() {
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, defaults(1, 8192, 1)));
        stub.on("POST", "/v1/register", Reply.json(200, "{\"ok\":true,\"status\":\"ACTIVE\"}"));
        char[] password = "a long enough passphrase 77".toCharArray();
        CompletionException e = assertThrows(CompletionException.class,
                () -> new AccountService(client, crypto).register("newperson", "New", "new@example.test", password).join());
        assertEquals(KdfRejectedException.Reason.BELOW_FLOOR, rejection(e).reason());
        assertEquals(0, requestsTo("/v1/register"));
        assertTrue(allZero(password));
    }

    @Test
    void anAccountThePersonCreatesIsPinnedAtOnce() {
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, defaults(3, 32768, 1)));
        stub.on("POST", "/v1/register", Reply.json(200, "{\"ok\":true,\"status\":\"ACTIVE\"}"));
        new AccountService(client, crypto).register("NewPerson", "New", "new@example.test", "a long enough passphrase 77".toCharArray()).join();
        assertEquals(3, pins.get(KdfPins.key(stub.url(), "newperson")).orElseThrow().iterations());
    }

    // ------------------------------------------------------------------ the vault

    @Test
    void settingUpAVaultNeverWrapsTheKeyUnderWeakSettings() {
        VaultService vault = new VaultService(client, new VaultApi(client), new VaultCache(dir.resolve("cache")), crypto,
                dir.resolve("vaults"), dir.resolve("scratch"), new UnlockThrottle());
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(1, 8192, 1)));
        stub.on("PUT", "/v1/vault/slots", Reply.json(200, "{\"ok\":true,\"revision\":1,\"slots\":[],\"sync\":{\"available\":false}}"));
        char[] password = "correct horse battery staple".toCharArray();

        CompletionException e = assertThrows(CompletionException.class, () -> vault.setUp(session(), password).join());

        assertEquals(KdfRejectedException.Reason.BELOW_FLOOR, rejection(e).reason());
        assertEquals(0, requestsTo("/v1/vault/slots"), "no wrapped key and no key derived from the password was sent");
        assertFalse(vault.isUnlockedFor(USER_ID));
        assertTrue(allZero(password));
    }

    @Test
    void unlockingAgainstADowngradedAnswerFailsClearlyInsteadOfWithWrongPassword() {
        VaultService vault = new VaultService(client, new VaultApi(client), new VaultCache(dir.resolve("cache")), crypto,
                dir.resolve("vaults"), dir.resolve("scratch"), new UnlockThrottle());
        guard.remember("bob", new KdfParameters(3, 32768, 1), 1);
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, prelogin(2, 16384, 1)));
        stub.on("GET", "/v1/vault/slots", Reply.json(200, "{\"ok\":true,\"revision\":1,\"slots\":[],\"sync\":{\"available\":false}}"));
        CompletionException e = assertThrows(CompletionException.class,
                () -> vault.unlock(session(), "correct horse battery staple".toCharArray()).join());
        assertEquals(KdfRejectedException.Reason.WEAKER_THAN_PINNED, rejection(e).reason());
    }
}
