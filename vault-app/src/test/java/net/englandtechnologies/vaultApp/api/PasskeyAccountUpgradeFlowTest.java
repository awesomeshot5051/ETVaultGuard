package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.LoginService.PasswordUpgradeOffer;
import net.englandtechnologies.vaultApp.api.LoginService.UpgradeStatus;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;

import static net.englandtechnologies.vaultApp.api.V2Fixture.*;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An account that signs in with a passkey alone never goes through the password login, which is what upgrades the others. Here the
 * person types the password once after the passkey sign-in, and the same upgrade request is made with it. What the client sent is
 * checked against the independent pieces in {@link V2Fixture}.
 */
class PasskeyAccountUpgradeFlowTest {

    private static final String INVALID = "{\"ok\":false,\"error\":\"invalid_credentials\"}";

    @TempDir Path dir;
    V2Fixture f;
    String upgradeBody;

    @BeforeEach
    void start() throws Exception {
        f = new V2Fixture(dir);
    }

    @AfterEach
    void stop() throws Exception {
        f.close();
    }

    private static String security(String scheme, boolean totp) {
        return "{\"ok\":true,\"totpEnabled\":" + totp + ",\"passkeys\":[],\"loginScheme\":" + (scheme == null ? "null" : "\"" + scheme + "\"") + "}";
    }

    private void programSecurity(String scheme, boolean totp) {
        f.stub.on("GET", "/v1/account/security", ok(security(scheme, totp)));
    }

    private void programUpgrade(Reply reply) {
        f.stub.on("POST", "/v2/auth/upgrade/begin", ok(begin("localhost")));
        f.stub.handle("POST", "/v2/auth/upgrade", seen -> {
            upgradeBody = seen.body();
            return reply;
        });
    }

    private LoginService service(ApiClient client) {
        return new LoginService(client, f.crypto);
    }

    private static boolean allZero(char[] c) {
        for (char x : c) {
            if (x != 0) {
                return false;
            }
        }
        return true;
    }

    // ------------------------------------------------------------------ what to offer

    @Test
    void anAccountOnTheOldLoginIsOfferedTheUpgradeAndOneWithAnAuthenticatorAppIsAlsoAskedForACode() {
        ApiClient client = f.client(false);
        programSecurity("V1", false);
        assertEquals(PasswordUpgradeOffer.ASK_PASSWORD, service(client).offerPasswordUpgrade(sessionOf(TOKEN)).join());
        programSecurity("V1", true);
        assertEquals(PasswordUpgradeOffer.ASK_PASSWORD_AND_CODE, service(client).offerPasswordUpgrade(sessionOf(TOKEN)).join());
        assertEquals(Optional.empty(), client.schemePins().get("bob"), "asking changes nothing");
    }

    @Test
    void anAccountOnV2IsNotOfferedAnythingAndASecondComputerLearnsItFromTheServer() {
        ApiClient client = f.client(false);
        programSecurity("V2_PENDING", false);
        assertEquals(PasswordUpgradeOffer.NONE, service(client).offerPasswordUpgrade(sessionOf(TOKEN)).join());
        assertEquals(Optional.of(SchemePins.State.V2_PENDING), client.schemePins().get("bob"));
        programSecurity("V2", false);
        assertEquals(PasswordUpgradeOffer.NONE, service(client).offerPasswordUpgrade(sessionOf(TOKEN)).join());
        assertEquals(Optional.of(SchemePins.State.V2), client.schemePins().get("bob"));
        assertTrue(client.schemePins().forbidsV1("bob"), "so a sensitive action on this computer sends a v2 proof, never an auth key");
    }

    @Test
    void aServerCannotLowerWhatThisComputerKnows() {
        ApiClient client = f.client(false);
        client.schemePins().raise("bob", SchemePins.State.V2);
        programSecurity("V1", false);
        assertEquals(PasswordUpgradeOffer.NONE, service(client).offerPasswordUpgrade(sessionOf(TOKEN)).join());
        assertEquals(Optional.of(SchemePins.State.V2), client.schemePins().get("bob"));
    }

    @Test
    void aServerThatDoesNotSayOrFailsOrANullSchemeOffersNothingAndNeverFailsTheSignIn() {
        ApiClient client = f.client(false);
        programSecurity(null, false);
        assertEquals(PasswordUpgradeOffer.NONE, service(client).offerPasswordUpgrade(sessionOf(TOKEN)).join());
        f.stub.on("GET", "/v1/account/security", Reply.json(500, "{\"ok\":false}"));
        assertEquals(PasswordUpgradeOffer.NONE, service(client).offerPasswordUpgrade(sessionOf(TOKEN)).join());
        programSecurity("SOMETHING_NEW", false);
        assertEquals(PasswordUpgradeOffer.NONE, service(client).offerPasswordUpgrade(sessionOf(TOKEN)).join());
    }

    @Test
    void withTheRecordOfV2AccountsDamagedNothingIsOffered() throws Exception {
        Path file = dir.resolve("scheme-pins.json");
        Files.writeString(file, "{not json");
        ApiClient client = f.client(InstallBinding.off(), SchemePins.inFile(file, f.stub.url()));
        programSecurity("V1", false);
        assertEquals(PasswordUpgradeOffer.NONE, service(client).offerPasswordUpgrade(sessionOf(TOKEN)).join());
    }

    // ------------------------------------------------------------------ the upgrade with the typed password

    @Test
    void theTypedPasswordRegistersTheKeyWithTheOldProofAndNothingElseIsSent() {
        programUpgrade(ok("{\"ok\":true,\"scheme\":\"V2_PENDING\"}"));
        ApiClient client = f.client(false);
        char[] password = PASSWORD.toCharArray();

        LoginService.UpgradeOutcome outcome = service(client).upgradeWithPassword(sessionOf(TOKEN), password, null, null).join();

        assertEquals(UpgradeStatus.UPGRADED, outcome.status());
        JsonNode body = json(upgradeBody);
        assertEquals(V1_AUTH_KEY, body.path("currentAuthKey").asString());
        assertArrayEquals(SIGN_PUBLIC_KEY, unb64(body.path("publicKey").asString()));
        byte[] transcript = transcript("etvg-register-v2", "localhost", "bob", CHALLENGE, SIGN_PUBLIC_KEY, "", SALT, 1, 1, 8192, 1);
        assertTrue(ed25519Verifies(SIGN_PUBLIC_KEY, transcript, unb64(body.path("signature").asString())));
        assertFalse(body.has("mfa"));
        assertEquals("Bearer " + TOKEN, only(f.stub.requests(), "/v2/auth/upgrade").header("authorization"));
        assertEquals(0, count(f.stub.requests(), "/v2/auth/login") + count(f.stub.requests(), "/v1/auth/login")
                + count(f.stub.requests(), "/v2/auth/begin"), "no sign-in is attempted: the server refuses the password logins for this account");
        assertEquals(Optional.of(SchemePins.State.V2_PENDING), client.schemePins().get("bob"));
        assertTrue(allZero(password), "the password is wiped");
    }

    @Test
    void aCodeIsSentForAnAccountWithAnAuthenticatorApp() {
        programUpgrade(ok("{\"ok\":true,\"scheme\":\"V2_PENDING\"}"));
        service(f.client(false)).upgradeWithPassword(sessionOf(TOKEN), PASSWORD.toCharArray(), "totp", "123456").join();
        JsonNode mfa = json(upgradeBody).path("mfa");
        assertEquals("totp", mfa.path("method").asString());
        assertEquals("123456", mfa.path("code").asString());
    }

    @Test
    void aWrongPasswordIsAskedAgainTwiceAndTheThirdEndsItWithNothingMoreSent() {
        programUpgrade(Reply.json(401, INVALID));
        ApiClient client = f.client(false);
        LoginService login = service(client);
        assertEquals(UpgradeStatus.WRONG_CREDENTIALS, login.upgradeWithPassword(sessionOf(TOKEN), "nope one".toCharArray(), null, null).join().status());
        assertEquals(UpgradeStatus.WRONG_CREDENTIALS, login.upgradeWithPassword(sessionOf(TOKEN), "nope two".toCharArray(), null, null).join().status());
        assertEquals(UpgradeStatus.GAVE_UP, login.upgradeWithPassword(sessionOf(TOKEN), "nope three".toCharArray(), null, null).join().status());
        long sent = count(f.stub.requests(), "/v2/auth/upgrade");
        assertEquals(3, sent, "each wrong try counts against the account on the server, so there are exactly three");
        assertEquals(UpgradeStatus.GAVE_UP, login.upgradeWithPassword(sessionOf(TOKEN), PASSWORD.toCharArray(), null, null).join().status());
        assertEquals(sent, count(f.stub.requests(), "/v2/auth/upgrade"), "a fourth try is not even sent");
        assertEquals(Optional.empty(), client.schemePins().get("bob"));
        // a new sign-in is a new offer
        programSecurity("V1", false);
        login.offerPasswordUpgrade(sessionOf(TOKEN)).join();
        programUpgrade(ok("{\"ok\":true,\"scheme\":\"V2_PENDING\"}"));
        assertEquals(UpgradeStatus.UPGRADED, login.upgradeWithPassword(sessionOf(TOKEN), PASSWORD.toCharArray(), null, null).join().status());
    }

    @Test
    void anOtherFailureIsNotAWrongPasswordAndLeavesTheAccountOnTheOldLogin() {
        programUpgrade(Reply.json(400, "{\"ok\":false,\"error\":\"bad_request\"}"));
        ApiClient client = f.client(false);
        assertEquals(UpgradeStatus.FAILED, service(client).upgradeWithPassword(sessionOf(TOKEN), PASSWORD.toCharArray(), null, null).join().status());
        assertEquals(Optional.empty(), client.schemePins().get("bob"));
    }

    @Test
    void aServerThatNamesItselfDifferentlyGetsNothingSigned() {
        f.stub.on("POST", "/v2/auth/upgrade/begin", ok(begin("evil.example")));
        programUpgrade(ok("{\"ok\":true}"));
        f.stub.on("POST", "/v2/auth/upgrade/begin", ok(begin("evil.example")));
        ApiClient client = f.client(false);
        assertEquals(UpgradeStatus.FAILED, service(client).upgradeWithPassword(sessionOf(TOKEN), PASSWORD.toCharArray(), null, null).join().status());
        assertEquals(0, count(f.stub.requests(), "/v2/auth/upgrade"));
    }

    @Test
    void anAccountThisComputerKnowsIsOnV2IsNotSentTheOldProof() {
        programUpgrade(ok("{\"ok\":true}"));
        ApiClient client = f.client(false);
        client.schemePins().raise("bob", SchemePins.State.V2_PENDING);
        assertEquals(UpgradeStatus.NOT_APPLICABLE, service(client).upgradeWithPassword(sessionOf(TOKEN), PASSWORD.toCharArray(), null, null).join().status());
        assertEquals(0, count(f.stub.requests(), "/v2/auth/upgrade"));
    }

    @Test
    void withTheRecordOfV2AccountsDamagedTheOldProofIsNeverSent() throws Exception {
        programUpgrade(ok("{\"ok\":true}"));
        Path file = dir.resolve("scheme-pins.json");
        Files.writeString(file, "{not json");
        ApiClient client = f.client(InstallBinding.off(), SchemePins.inFile(file, f.stub.url()));
        char[] password = PASSWORD.toCharArray();
        CompletionException e = assertThrows(CompletionException.class,
                () -> service(client).upgradeWithPassword(sessionOf(TOKEN), password, null, null).join());
        assertEquals(Kind.SCHEME_PINS_DAMAGED, ((ApiException) e.getCause()).kind());
        assertEquals(0, count(f.stub.requests(), "/v2/auth/upgrade") + count(f.stub.requests(), "/v2/auth/upgrade/begin"));
        assertTrue(allZero(password));
    }

    @Test
    void theSameSettingsAreRememberedOnlyAfterTheServerAcceptedTheProof() {
        AtomicInteger calls = new AtomicInteger();
        f.stub.on("POST", "/v2/auth/upgrade/begin", ok(begin("localhost")));
        f.stub.handle("POST", "/v2/auth/upgrade", seen -> calls.incrementAndGet() == 1 ? Reply.json(401, INVALID) : ok("{\"ok\":true}"));
        Path pinFile = dir.resolve("kdf-pins.json");
        ApiClient client = new ApiClient(f.config(), new KdfGuard(net.englandtechnologies.crypto.KdfPolicy.PERMISSIVE, new KdfPins(pinFile), f.stub.url()),
                InstallBinding.off(), SchemePins.inMemory());
        LoginService login = service(client);
        login.upgradeWithPassword(sessionOf(TOKEN), "wrong".toCharArray(), null, null).join();
        assertFalse(Files.exists(pinFile), "a refused proof proves nothing about the settings");
        login.upgradeWithPassword(sessionOf(TOKEN), PASSWORD.toCharArray(), null, null).join();
        assertTrue(new KdfPins(pinFile).get(KdfPins.key(f.stub.url(), "bob")).isPresent());
    }
}
