package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.config.AppConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Signing in with a second factor, the passkey hand-off to the browser, and the security settings calls,
 * against a stub server that records what the client really sends.
 */
class SecondFactorFlowTest {

    /** Auth key for "correct horse battery staple", salt 00..0f, t=1 m=8192 p=1 (contract vector 2). */
    private static final String VECTOR_KEY = "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8";
    private static final String PRELOGIN = "{\"kdf\":\"argon2id\",\"salt\":\"AAECAwQFBgcICQoLDA0ODw\","
            + "\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final String MFA_TOKEN = "M".repeat(43);
    private static final String CHALLENGE = "{\"ok\":true,\"mfaRequired\":true,\"mfaToken\":\"" + MFA_TOKEN
            + "\",\"expiresInSeconds\":300,\"methods\":[\"totp\",\"passkey\",\"recovery\"]}";
    private static final String LOGIN_OK = "{\"ok\":true,\"token\":\"" + "T".repeat(43) + "\",\"expiresAt\":4102444800000,"
            + "\"idleTimeoutSeconds\":900,\"user\":{\"id\":\"u1\",\"username\":\"bob\",\"displayName\":\"Bob\","
            + "\"mustChangePassword\":false,\"role\":\"USER\"},\"allowedActions\":[]}";
    private static final String PASSWORD = "correct horse battery staple";

    private StubServer stub;
    private ApiClient client;
    private ExecutorService crypto;
    private LoginService login;
    private SecurityService security;
    private Session session;

    @BeforeEach
    void start() throws Exception {
        stub = new StubServer();
        client = new ApiClient(AppConfig.of(stub.url(), Duration.ofSeconds(10), Duration.ofSeconds(10), stub.certificate()));
        crypto = Executors.newSingleThreadExecutor();
        login = new LoginService(client, crypto);
        security = new SecurityService(client, crypto);
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        session = ((ApiModels.SignedIn) login.login("bob", PASSWORD.toCharArray()).join()).session();
        stub.requests().clear();
    }

    @AfterEach
    void stop() throws Exception {
        crypto.shutdownNow();
        stub.close();
    }

    private static ApiException failure(CompletableFuture<?> future) {
        CompletionException e = assertThrows(CompletionException.class, future::join);
        return (ApiException) e.getCause();
    }

    private ApiModels.MfaChallenge challenge() {
        stub.on("POST", "/v1/auth/login", Reply.json(200, CHALLENGE));
        var step = login.login("bob", PASSWORD.toCharArray()).join();
        return assertInstanceOf(ApiModels.SecondFactorNeeded.class, step).challenge();
    }

    // ------------------------------------------------------------------ the sign-in

    @Test
    void aSecondFactorAnswerIsNotASessionAndHidesItsToken() {
        ApiModels.MfaChallenge c = challenge();
        assertEquals(List.of("totp", "passkey", "recovery"), c.methods());
        assertTrue(c.offers("passkey"));
        assertFalse(c.toString().contains("MMMM"), "the token must not appear in toString");
        assertEquals(300, c.expiresInSeconds());
    }

    @Test
    void theCodeGoesToTheVerifyEndpointWithTheTokenAndTheMethod() {
        ApiModels.MfaChallenge c = challenge();
        stub.on("POST", "/v1/auth/mfa/verify", Reply.json(200, LOGIN_OK));
        Session done = login.verifySecondFactor(c, "totp", "123456").join();
        assertEquals("bob", done.user().username());
        var request = stub.last();
        assertEquals("/v1/auth/mfa/verify", request.path());
        assertTrue(request.body().contains("\"mfaToken\":\"" + MFA_TOKEN + "\""), request.body());
        assertTrue(request.body().contains("\"method\":\"totp\"") && request.body().contains("\"code\":\"123456\""), request.body());
        assertNull(request.header("authorization"), "the MFA token is not a bearer token");
    }

    @Test
    void aWrongCodeIsInvalidCredentials() {
        ApiModels.MfaChallenge c = challenge();
        stub.on("POST", "/v1/auth/mfa/verify", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        assertEquals(Kind.INVALID_CREDENTIALS, failure(login.verifySecondFactor(c, "recovery", "abcde-fghjk")).kind());
    }

    // ------------------------------------------------------------------ passkeys at sign-in

    @Test
    void thePasskeyAddressMustBeHttpsBeforeItIsEverOpened() {
        ApiModels.MfaChallenge c = challenge();
        stub.on("POST", "/v1/auth/mfa/passkey/start", Reply.json(200,
                "{\"ok\":true,\"ceremonyId\":\"" + "C".repeat(43) + "\",\"url\":\"http://evil.example/x\",\"expiresInSeconds\":300}"));
        assertEquals(Kind.PROTOCOL, failure(login.startPasskey(c)).kind());
        stub.on("POST", "/v1/auth/mfa/passkey/start", Reply.json(200,
                "{\"ok\":true,\"ceremonyId\":\"" + "C".repeat(43) + "\",\"url\":\"file:///etc/passwd\",\"expiresInSeconds\":300}"));
        assertEquals(Kind.PROTOCOL, failure(login.startPasskey(c)).kind());
    }

    @Test
    void pollingIsEmptyWhilePendingAndGivesTheSessionWhenTheBrowserIsDone() {
        ApiModels.MfaChallenge c = challenge();
        stub.on("POST", "/v1/auth/mfa/passkey/start", Reply.json(200,
                "{\"ok\":true,\"ceremonyId\":\"" + "C".repeat(43) + "\",\"url\":\"https://vault.example.com/v1/web/passkey/" + "C".repeat(43)
                        + "\",\"expiresInSeconds\":300}"));
        ApiModels.Ceremony ceremony = login.startPasskey(c).join();
        assertTrue(ceremony.url().startsWith("https://vault.example.com/"));
        assertFalse(ceremony.toString().contains("CCCC"), "the secret address stays out of logs");

        stub.on("POST", "/v1/auth/mfa/passkey/poll", Reply.json(200, "{\"ok\":true,\"status\":\"PENDING\"}"));
        assertTrue(login.pollPasskey(c, ceremony).join().isEmpty());
        var poll = stub.last();
        assertTrue(poll.body().contains("\"mfaToken\":\"" + MFA_TOKEN + "\"") && poll.body().contains("\"ceremonyId\":\"" + "C".repeat(43) + "\""), poll.body());

        stub.on("POST", "/v1/auth/mfa/passkey/poll", Reply.json(200, LOGIN_OK));
        assertEquals("bob", login.pollPasskey(c, ceremony).join().orElseThrow().user().username());
    }

    @Test
    void aRejectedPasskeyEndsThePollWithAnError() {
        ApiModels.MfaChallenge c = challenge();
        stub.on("POST", "/v1/auth/mfa/passkey/poll", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        var ceremony = new ApiModels.Ceremony("C".repeat(43), "https://vault.example.com/x", 300);
        assertEquals(Kind.INVALID_CREDENTIALS, failure(login.pollPasskey(c, ceremony)).kind());
    }

    // ------------------------------------------------------------------ the security settings

    @Test
    void theStatusIsParsed() {
        stub.on("GET", "/v1/account/security", Reply.json(200, "{\"ok\":true,\"email\":\"bob@example.com\",\"emailVerified\":true,"
                + "\"emailAvailable\":true,\"totpEnabled\":true,\"recoveryCodesLeft\":9,\"passkeysAvailable\":true,"
                + "\"passkeys\":[{\"id\":\"p1\",\"name\":\"Phone\",\"createdAt\":1700000000000,\"lastUsedAt\":null}]}"));
        ApiModels.SecurityStatus s = security.status(session).join();
        assertEquals("bob@example.com", s.email());
        assertTrue(s.emailVerified() && s.totpEnabled() && s.passkeysAvailable());
        assertEquals(9, s.recoveryCodesLeft());
        assertEquals("Phone", s.passkeys().getFirst().name());
        assertNull(s.passkeys().getFirst().lastUsedAt());
        assertEquals("Bearer " + "T".repeat(43), stub.last().header("authorization"));
    }

    @Test
    void aMissingEmailIsNull() {
        stub.on("GET", "/v1/account/security", Reply.json(200, "{\"ok\":true,\"email\":null,\"totpEnabled\":false,\"passkeys\":[]}"));
        assertNull(security.status(session).join().email());
    }

    @Test
    void turningOnTheAuthenticatorAppSendsTheDerivedKeyNotThePasswordAndWipesIt() {
        stub.on("POST", "/v1/account/mfa/totp/begin", Reply.json(200, "{\"ok\":true,\"secret\":\"JBSWY3DPEHPK3PXP\","
                + "\"uri\":\"otpauth://totp/ETVaultGuard:bob?secret=JBSWY3DPEHPK3PXP\"}"));
        char[] password = PASSWORD.toCharArray();
        ApiModels.TotpSetup setup = security.beginTotp(session, password).join();
        assertEquals("JBSWY3DPEHPK3PXP", setup.secret());
        assertFalse(setup.toString().contains("JBSWY"), "the secret stays out of toString");
        for (var r : stub.requests()) {
            assertFalse(r.body().contains("correct horse"), "the password must never be sent: " + r.body());
        }
        assertTrue(stub.last().body().contains("\"currentAuthKey\":\"" + VECTOR_KEY + "\""), stub.last().body());
        assertTrue(allZero(password));
    }

    @Test
    void theRecoveryCodesComeBackWhenTheAppIsConfirmed() {
        stub.on("POST", "/v1/account/mfa/totp/confirm", Reply.json(200, "{\"ok\":true,\"recoveryCodes\":[\"aaaaa-bbbbb\",\"ccccc-ddddd\"]}"));
        assertEquals(List.of("aaaaa-bbbbb", "ccccc-ddddd"), security.confirmTotp(session, "123456").join());
        assertTrue(stub.last().body().contains("\"code\":\"123456\""));
        stub.on("POST", "/v1/account/mfa/totp/confirm", Reply.json(200, "{\"ok\":true,\"recoveryCodes\":[]}"));
        assertTrue(security.confirmTotp(session, "123456").join().isEmpty());
    }

    @Test
    void aWrongPasswordIsInvalidCredentialsAndStillWipesThePassword() {
        stub.on("POST", "/v1/account/mfa/totp/disable", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        char[] password = "not the password".toCharArray();
        assertEquals(Kind.INVALID_CREDENTIALS, failure(security.disableTotp(session, password)).kind());
        assertTrue(allZero(password));
    }

    @Test
    void addingAPasskeyAsksTheServerForACeremonyAndPollsIt() {
        stub.on("POST", "/v1/account/mfa/passkeys/begin", Reply.json(200,
                "{\"ok\":true,\"ceremonyId\":\"" + "C".repeat(43) + "\",\"url\":\"https://vault.example.com/v1/web/passkey/x\",\"expiresInSeconds\":300}"));
        ApiModels.Ceremony ceremony = security.beginPasskey(session, PASSWORD.toCharArray(), "Laptop").join();
        assertTrue(stub.last().body().contains("\"name\":\"Laptop\"") && stub.last().body().contains(VECTOR_KEY), stub.last().body());

        stub.on("POST", "/v1/account/mfa/passkeys/poll", Reply.json(200, "{\"ok\":true,\"status\":\"PENDING\"}"));
        assertEquals("PENDING", security.pollPasskey(session, ceremony).join().status());
        stub.on("POST", "/v1/account/mfa/passkeys/poll", Reply.json(200,
                "{\"ok\":true,\"status\":\"DONE\",\"passkey\":{\"id\":\"p1\",\"name\":\"Laptop\"},\"recoveryCodes\":[\"aaaaa-bbbbb\"]}"));
        ApiModels.PasskeyProgress done = security.pollPasskey(session, ceremony).join();
        assertTrue(done.isDone());
        assertEquals(List.of("aaaaa-bbbbb"), done.recoveryCodes());
    }

    @Test
    void removingAPasskeyNamesItInThePathAndSendsThePasswordKey() {
        stub.on("POST", "/v1/account/mfa/passkeys/p1/delete", Reply.json(200, "{\"ok\":true}"));
        security.deletePasskey(session, "p1", PASSWORD.toCharArray()).join();
        assertEquals("/v1/account/mfa/passkeys/p1/delete", stub.last().path());
        assertTrue(stub.last().body().contains(VECTOR_KEY));
    }

    @Test
    void theEmailCallsGoToTheEmailEndpoints() {
        stub.on("POST", "/v1/account/email/change", Reply.json(200, "{\"ok\":true}"));
        security.changeEmail(session, PASSWORD.toCharArray(), "new@example.com").join();
        assertTrue(stub.last().body().contains("\"email\":\"new@example.com\"") && stub.last().body().contains(VECTOR_KEY));

        stub.on("POST", "/v1/account/email/send-code", Reply.json(200, "{\"ok\":true}"));
        security.sendEmailCode(session).join();
        assertEquals("/v1/account/email/send-code", stub.last().path());

        stub.on("POST", "/v1/account/email/verify", Reply.json(200, "{\"ok\":true}"));
        security.verifyEmail(session, "654321").join();
        assertTrue(stub.last().body().contains("\"code\":\"654321\""));
    }

    @Test
    void aTakenEmailAddressIsItsOwnKindOfError() {
        stub.on("POST", "/v1/account/email/change", Reply.json(409, "{\"ok\":false,\"error\":\"email_taken\"}"));
        assertEquals(Kind.EMAIL_TAKEN, failure(security.changeEmail(session, PASSWORD.toCharArray(), "x@example.com")).kind());
    }

    // ------------------------------------------------------------------ registering with an email address

    @Test
    void registeringSendsTheEmailAddressAndCreatingAUserMayOmitIt() {
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, "{\"kdf\":\"argon2id\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}"));
        stub.on("POST", "/v1/register", Reply.json(200, "{\"ok\":true,\"status\":\"ACTIVE\"}"));
        var accounts = new AccountService(client, crypto);
        accounts.register("newcomer", "New", " new@example.com ", "my own chosen passphrase".toCharArray()).join();
        assertTrue(stub.last().body().contains("\"email\":\"new@example.com\""), stub.last().body());

        stub.on("POST", "/v1/users", Reply.json(200, "{\"ok\":true,\"user\":{\"id\":\"u9\",\"username\":\"x\",\"displayName\":\"X\",\"role\":\"USER\"}}"));
        accounts.createUser("T", ApiModels.Role.USER, true, "x", "X", "  ", "another passphrase".toCharArray()).join();
        assertFalse(stub.last().body().contains("\"email\""), "a blank address is not sent: " + stub.last().body());
    }

    @Test
    void aDuplicateEmailAtRegistrationIsReportedAsSuch() {
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, "{\"kdf\":\"argon2id\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}"));
        stub.on("POST", "/v1/register", Reply.json(409, "{\"ok\":false,\"error\":\"email_taken\"}"));
        assertEquals(Kind.EMAIL_TAKEN, failure(new AccountService(client, crypto)
                .register("newcomer", "New", "taken@example.com", "my own chosen passphrase".toCharArray())).kind());
    }

    @Test
    void resettingAnotherUsersSecondFactorsCallsTheAdminEndpoint() {
        stub.on("POST", "/v1/admin/users/u7/mfa-reset", Reply.json(200, "{\"ok\":true}"));
        new AdminApi(client).resetSecondFactors("TOK", "u7").join();
        assertEquals("/v1/admin/users/u7/mfa-reset", stub.last().path());
        assertEquals("Bearer TOK", stub.last().header("authorization"));
    }

    private static boolean allZero(char[] chars) {
        for (char c : chars) {
            if (c != 0) {
                return false;
            }
        }
        return chars.length > 0 && Arrays.equals(chars, new char[chars.length]);
    }

    // ------------------------------------------------------------------ required second factor and passkey-only sign-in

    @Test
    void aSessionThatMustSetUpASecondFactorSaysSo() {
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK.replace("\"role\":\"USER\"", "\"role\":\"USER\",\"mfaSetupRequired\":true")));
        Session s = ((ApiModels.SignedIn) login.login("bob", PASSWORD.toCharArray()).join()).session();
        assertTrue(s.user().mfaSetupRequired());
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        assertFalse(((ApiModels.SignedIn) login.login("bob", PASSWORD.toCharArray()).join()).session().user().mfaSetupRequired());
    }

    @Test
    void theStatusCarriesTheRequirementAndThePasskeyOption() {
        stub.on("GET", "/v1/account/security", Reply.json(200, "{\"ok\":true,\"email\":null,\"totpEnabled\":false,\"passkeys\":[],"
                + "\"mfaRequired\":true,\"passkeyLogin\":true,\"passkeyLoginAllowed\":true}"));
        ApiModels.SecurityStatus st = security.status(session).join();
        assertTrue(st.mfaRequired() && st.passkeyLogin() && st.passkeyLoginAllowed());
        assertFalse(st.hasSecondFactor());
    }

    @Test
    void turningPasskeySignInOnSendsThePasswordKeyAndTheChoice() {
        stub.on("POST", "/v1/account/mfa/passwordless", Reply.json(200, "{\"ok\":true}"));
        char[] password = PASSWORD.toCharArray();
        security.setPasswordless(session, password, true).join();
        assertTrue(stub.last().body().contains("\"enabled\":true") && stub.last().body().contains(VECTOR_KEY), stub.last().body());
        assertTrue(allZero(password));
    }

    @Test
    void thePasskeyOnlySignInKeepsItsPollTokenOutOfTheAddress() {
        stub.on("POST", "/v1/auth/passkey/start", Reply.json(200, "{\"ok\":true,\"ceremonyId\":\"" + "C".repeat(43)
                + "\",\"url\":\"https://vault.example.com/v1/web/passkey/" + "C".repeat(43) + "\",\"pollToken\":\"" + "P".repeat(43)
                + "\",\"expiresInSeconds\":300}"));
        ApiModels.PasswordlessStart start = login.startPasswordless().join();
        assertFalse(start.ceremony().url().contains("PPPP"), "the browser's address must not carry the poll token");
        assertFalse(start.toString().contains("PPPP"));
        assertNull(stub.last().header("authorization"));

        stub.on("POST", "/v1/auth/passkey/poll", Reply.json(200, "{\"ok\":true,\"status\":\"PENDING\"}"));
        assertTrue(login.pollPasswordless(start).join().isEmpty());
        assertTrue(stub.last().body().contains("\"pollToken\":\"" + "P".repeat(43) + "\""), stub.last().body());
        stub.on("POST", "/v1/auth/passkey/poll", Reply.json(200, LOGIN_OK));
        assertEquals("bob", login.pollPasswordless(start).join().orElseThrow().user().username());
    }

    @Test
    void aPasskeyOnlyStartWithoutAPollTokenIsAProtocolError() {
        stub.on("POST", "/v1/auth/passkey/start", Reply.json(200, "{\"ok\":true,\"ceremonyId\":\"" + "C".repeat(43)
                + "\",\"url\":\"https://vault.example.com/x\",\"expiresInSeconds\":300}"));
        assertEquals(Kind.PROTOCOL, failure(login.startPasswordless()).kind());
    }

    @Test
    void theAdminCallsForTheRequirementAndTheSystemSetting() {
        AdminApi admin = new AdminApi(client);
        stub.on("PUT", "/v1/admin/users/u7/mfa-requirement", Reply.json(200, "{\"ok\":true}"));
        admin.setMfaRequirement("TOK", "u7", true).join();
        assertTrue(stub.last().body().contains("\"required\":true"));

        stub.on("GET", "/v1/system/mfa-policy", Reply.json(200, "{\"ok\":true,\"requiredFor\":\"ADMINS\",\"passkeyLoginAllowed\":true}"));
        ApiModels.MfaPolicy policy = admin.getMfaPolicy("TOK").join();
        assertEquals("ADMINS", policy.requiredFor());
        assertTrue(policy.passkeyLoginAllowed());

        stub.on("PUT", "/v1/system/mfa-policy", Reply.json(200, "{\"ok\":true}"));
        admin.setMfaPolicy("TOK", new ApiModels.MfaPolicy("ALL", false)).join();
        assertTrue(stub.last().body().contains("\"requiredFor\":\"ALL\"") && stub.last().body().contains("\"passkeyLoginAllowed\":false"));
    }

    @Test
    void theUserListShowsWhoIsRequiredAndWhoHasASecondFactor() {
        stub.on("GET", "/v1/admin/users", Reply.json(200, "{\"ok\":true,\"users\":[{\"id\":\"u1\",\"username\":\"bob\",\"displayName\":\"Bob\","
                + "\"role\":\"USER\",\"status\":\"ACTIVE\",\"lastLoginAt\":null,\"mfaRequired\":true,\"mfaEnabled\":false}]}"));
        var user = new AdminApi(client).listUsers("TOK").join().getFirst();
        assertTrue(user.mfaRequired());
        assertFalse(user.mfaEnabled());
    }

    @Test
    void theLoginScreenLearnsWhetherPasskeySignInIsOffered() {
        stub.on("GET", "/v1/registration/status", Reply.json(200, "{\"ok\":true,\"mode\":\"OPEN\",\"policy\":{\"minLength\":12,\"maxLength\":128},\"passkeyLogin\":true}"));
        assertTrue(client.registrationInfo().join().passkeyLogin());
        stub.on("GET", "/v1/registration/status", Reply.json(200, "{\"ok\":true,\"mode\":\"OPEN\",\"policy\":{\"minLength\":12,\"maxLength\":128}}"));
        assertFalse(client.registrationInfo().join().passkeyLogin());
    }
}
