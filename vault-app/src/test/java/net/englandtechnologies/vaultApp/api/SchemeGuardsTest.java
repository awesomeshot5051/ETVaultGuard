package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.vaultApp.api.ApiException.Kind;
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

import static net.englandtechnologies.vaultApp.api.V2Fixture.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Three rules about the old login: a damaged record of v2 accounts closes it for everyone, repeated wrong authenticator codes at the
 * upgrade stop at three, and a second computer with no record signs in with v2 first and then works.
 */
class SchemeGuardsTest {

    private static final String INVALID = "{\"ok\":false,\"error\":\"invalid_credentials\"}";
    private static final String NOT_FOUND = "{\"ok\":false,\"error\":\"not_found\"}";
    private static final String DEFAULTS = "{\"kdf\":\"argon2id\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final String PRELOGIN = "{\"kdf\":\"argon2id\",\"salt\":\"" + b64(SALT) + "\",\"iterations\":1,\"memoryKiB\":8192,"
            + "\"parallelism\":1,\"version\":1}";

    @TempDir
    Path dir;
    V2Fixture f;
    Path pinFile;

    @BeforeEach
    void start() throws Exception {
        f = new V2Fixture(dir);
        pinFile = dir.resolve("scheme-pins.json");
    }

    @AfterEach
    void stop() throws Exception {
        f.close();
    }

    private ApiClient clientWithDamagedPins() throws Exception {
        Files.writeString(pinFile, "{not json");
        return f.client(InstallBinding.off(), SchemePins.inFile(pinFile, f.stub.url()));
    }

    private static ApiException failure(Runnable run) {
        return (ApiException) assertThrows(CompletionException.class, run::run).getCause();
    }

    private void assertNothingFromTheOldLoginWasSent() {
        for (var s : f.stub.requests()) {
            assertFalse(s.path().startsWith("/v1/auth/prelogin") || s.path().equals("/v1/auth/login") || s.path().equals("/v1/register")
                    || s.body().contains("authKey") || s.body().contains("currentAuthKey"), s.path() + " " + s.body());
        }
    }

    // ------------------------------------------------------------------ a damaged record

    @Test
    void withTheRecordDamagedAServerWithNoV2CannotMakeTheClientSendAnAuthKey() throws Exception {
        f.stub.on("POST", "/v2/auth/begin", Reply.json(404, NOT_FOUND));
        f.stub.on("POST", "/v1/auth/prelogin", ok(PRELOGIN));
        ApiClient client = clientWithDamagedPins();
        ApiException e = failure(() -> new LoginService(client, f.crypto).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(Kind.SCHEME_PINS_DAMAGED, e.kind());
        assertNothingFromTheOldLoginWasSent();
    }

    @Test
    void withTheRecordDamagedARefusedV2SignInIsNotAReasonToTryTheOldLogin() throws Exception {
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v2/auth/login", Reply.json(401, INVALID));
        ApiClient client = clientWithDamagedPins();
        ApiException e = failure(() -> new LoginService(client, f.crypto).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(Kind.SCHEME_PINS_DAMAGED, e.kind());
        assertNothingFromTheOldLoginWasSent();
    }

    @Test
    void aV2SignInStillWorksWithTheRecordDamagedAndDoesNotOverwriteTheFile() throws Exception {
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v2/auth/login", ok(loginOk(TOKEN)));
        ApiClient client = clientWithDamagedPins();
        ApiModels.LoginStep step = new LoginService(client, f.crypto).login("bob", PASSWORD.toCharArray()).join();
        assertTrue(step instanceof ApiModels.SignedIn);
        assertEquals("{not json", Files.readString(pinFile));
    }

    @Test
    void withTheRecordDamagedNoProofOfThePasswordIsMadeBecauseNobodyKnowsWhichKindTheAccountNeeds() throws Exception {
        ApiClient client = clientWithDamagedPins();
        Session session = sessionOf(TOKEN);
        assertEquals(Kind.SCHEME_PINS_DAMAGED, failure(() -> new SecurityService(client, f.crypto).beginTotp(session, PASSWORD.toCharArray()).join()).kind());
        assertEquals(Kind.SCHEME_PINS_DAMAGED, failure(() -> new SwitchUserService(client, client.admin(), f.crypto)
                .switchTo(session, "t", PASSWORD.toCharArray()).join()).kind());
        assertEquals(Kind.SCHEME_PINS_DAMAGED, failure(() -> new PasswordService(client, f.crypto)
                .changePassword(session, PASSWORD.toCharArray(), "another long passphrase".toCharArray()).join()).kind());
        assertEquals(0, f.stub.requests().size(), "not even a request was made");
    }

    @Test
    void withTheRecordDamagedTheOldRegistrationFallbackIsRefusedToo() throws Exception {
        f.stub.on("POST", "/v2/auth/register/begin", Reply.json(404, NOT_FOUND));
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        ApiClient client = clientWithDamagedPins();
        ApiException e = failure(() -> new AccountService(client, f.crypto).register("newbie", "N", "n@example.test", "a brand new passphrase".toCharArray()).join());
        assertEquals(Kind.SCHEME_PINS_DAMAGED, e.kind());
        assertNothingFromTheOldLoginWasSent();
    }

    @Test
    void afterAnExplicitResetTheOldLoginWorksAgainForAnAccountThatHasNoPin() throws Exception {
        f.stub.on("POST", "/v2/auth/begin", Reply.json(404, NOT_FOUND));
        f.stub.on("POST", "/v1/auth/prelogin", ok(PRELOGIN));
        f.stub.on("POST", "/v1/auth/login", ok(loginOk(TOKEN)));
        ApiClient client = clientWithDamagedPins();
        LoginService login = new LoginService(client, f.crypto);
        assertEquals(Kind.SCHEME_PINS_DAMAGED, failure(() -> login.login("bob", PASSWORD.toCharArray()).join()).kind());

        login.resetSchemePins();

        assertTrue(login.login("bob", PASSWORD.toCharArray()).join() instanceof ApiModels.SignedIn);
        assertTrue(Files.readString(pinFile).contains("\"format\""));
    }

    // ------------------------------------------------------------------ wrong authenticator codes at the upgrade

    @Test
    void theThirdWrongCodeCancelsTheUpgradeAndTheSignInStaysOnTheOldLogin() {
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v2/auth/login", Reply.json(401, INVALID));
        f.stub.on("POST", "/v1/auth/login", ok(mfa("[\"totp\",\"recovery\"]")));
        f.stub.on("POST", "/v1/auth/mfa/verify", ok(loginOk(TOKEN)));
        f.stub.on("POST", "/v2/auth/upgrade/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v2/auth/upgrade", Reply.json(401, INVALID));
        ApiClient client = f.client(false);
        LoginService login = new LoginService(client, f.crypto);
        ApiModels.MfaChallenge challenge = ((ApiModels.SecondFactorNeeded) login.login("bob", PASSWORD.toCharArray()).join()).challenge();
        Session session = login.verifySecondFactor(challenge, "totp", "123456").join();
        assertTrue(login.upgradeWaitingForCode(session));

        assertEquals(LoginService.UpgradeStatus.WRONG_CODE, login.upgradeAfterSecondFactor(session, "totp", "000001").join().status());
        assertEquals(LoginService.UpgradeStatus.WRONG_CODE, login.upgradeAfterSecondFactor(session, "totp", "000002").join().status());
        assertTrue(login.upgradeWaitingForCode(session), "two wrong codes: still asking");
        assertEquals(LoginService.UpgradeStatus.GAVE_UP, login.upgradeAfterSecondFactor(session, "totp", "000003").join().status());

        assertFalse(login.upgradeWaitingForCode(session), "the keys are wiped");
        assertEquals(LoginService.UpgradeStatus.NOT_APPLICABLE, login.upgradeAfterSecondFactor(session, "totp", "000004").join().status());
        assertEquals(3, count(f.stub.requests(), "/v2/auth/upgrade"), "exactly three codes reached the server, never a fourth");
        assertEquals(Optional.empty(), client.schemePins().get("bob"), "the account stays on the old login");
    }

    // ------------------------------------------------------------------ a second computer

    @Test
    void aSecondComputerWithNoRecordSignsInWithV2ThenDoesASensitiveActionWithAV2ProofAndNoAuthKey() {
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v2/auth/login", ok(loginOk(TOKEN)));
        f.stub.on("POST", "/v2/auth/reauth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v1/account/mfa/totp/begin", ok("{\"secret\":\"S\",\"uri\":\"otpauth://x\"}"));
        ApiClient secondComputer = f.client(false); // a fresh record: this computer has never seen the account
        assertEquals(Optional.empty(), secondComputer.schemePins().get("bob"));

        Session session = ((ApiModels.SignedIn) new LoginService(secondComputer, f.crypto).login("bob", PASSWORD.toCharArray()).join()).session();
        assertEquals(Optional.of(SchemePins.State.V2), secondComputer.schemePins().get("bob"), "the sign-in itself pinned it");

        new SecurityService(secondComputer, f.crypto).beginTotp(session, PASSWORD.toCharArray()).join();

        JsonNode body = json(only(f.stub.requests(), "/v1/account/mfa/totp/begin").body());
        assertTrue(body.path("reauth").has("signature"));
        assertFalse(body.has("currentAuthKey"));
        assertEquals(0, count(f.stub.requests(), "/v1/auth/prelogin"));
        assertEquals(0, count(f.stub.requests(), "/v1/auth/login"));
        assertNothingFromTheOldLoginWasSent();
    }
}
