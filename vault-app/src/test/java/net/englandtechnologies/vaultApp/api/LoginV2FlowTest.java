package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.KdfPolicy;
import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.api.StubServer.Seen;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;

import static net.englandtechnologies.vaultApp.api.V2Fixture.*;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The v2 login, the upgrade after an old login, and the rules that stop a downgrade, against a stub server. What the client sent is
 * checked independently of the client: the transcript is rebuilt by hand and signatures are verified with the JDK.
 */
class LoginV2FlowTest {

    @TempDir
    Path dir;
    V2Fixture f;

    @BeforeEach
    void start() throws Exception {
        f = new V2Fixture(dir);
    }

    @AfterEach
    void stop() throws Exception {
        f.close();
    }

    private LoginService service(ApiClient client) {
        return new LoginService(client, f.crypto);
    }

    private static Session signedIn(ApiModels.LoginStep step) {
        return assertInstanceOf(ApiModels.SignedIn.class, step).session();
    }

    private static ApiException failure(Runnable run) {
        CompletionException e = assertThrows(CompletionException.class, run::run);
        return (ApiException) e.getCause();
    }

    private static final String NOT_FOUND = "{\"ok\":false,\"error\":\"not_found\"}";
    private static final String INVALID = "{\"ok\":false,\"error\":\"invalid_credentials\"}";

    // ------------------------------------------------------------------ the v2 login

    @Test
    void theV2LoginSignsTheChallengeAndSendsNoPasswordOrAuthKey() {
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v2/auth/login", ok(loginOk(TOKEN)));
        ApiClient client = f.client(false);

        Session session = signedIn(service(client).login("Bob", PASSWORD.toCharArray()).join());

        assertEquals(TOKEN, session.token());
        List<Seen> seen = f.stub.requests();
        assertEquals(2, seen.size(), "begin and login, nothing from the old login: " + seen);
        JsonNode body = json(only(seen, "/v2/auth/login").body());
        assertEquals(java.util.Set.of("username", "challenge", "signature"), fieldNames(body));
        assertEquals("bob", body.path("username").asString());
        byte[] signature = unb64(body.path("signature").asString());
        byte[] expected = transcript("etvg-login-v2", "localhost", "bob", CHALLENGE, SIGN_PUBLIC_KEY, "", SALT, 1, 1, 8192, 1);
        assertTrue(ed25519Verifies(SIGN_PUBLIC_KEY, expected, signature), "the signature must verify over the transcript");
        for (Seen s : seen) {
            assertFalse(s.body().contains(V1_AUTH_KEY) || s.body().contains("correct horse"), s.body());
        }
        assertEquals(java.util.Optional.of(SchemePins.State.V2), client.schemePins().get("bob"));
    }

    private static java.util.Set<String> fieldNames(JsonNode node) {
        java.util.Set<String> names = new java.util.TreeSet<>();
        node.properties().forEach(e -> names.add(e.getKey()));
        return names;
    }

    @Test
    void theInstallKeyThumbprintIsSignedAndTheSessionIsBound() {
        f.stub.on("POST", "/v2/auth/begin", withNonce(ok(begin("localhost")), "bm9uY2UtMQ"));
        f.stub.handle("POST", "/v2/auth/login", seen -> withNonce(ok(loginOk(TOKEN)), "bm9uY2UtMg"));
        f.stub.handle("POST", "/v1/auth/keepalive", seen -> ok("{\"expiresAt\":4102444800000,\"idleTimeoutSeconds\":900,\"allowedActions\":[]}"));
        ApiClient client = f.client(true);

        Session session = signedIn(service(client).login("bob", PASSWORD.toCharArray()).join());

        Seen login = only(f.stub.requests(), "/v2/auth/login");
        Decoded proof = decodeProof(login.header("dpop"));
        assertTrue(proof.signatureOk());
        assertEquals("POST", proof.claims().path("htm").asString());
        assertEquals(f.stub.url() + "/v2/auth/login", proof.claims().path("htu").asString());
        assertEquals("bm9uY2UtMQ", proof.claims().path("nonce").asString());
        assertFalse(proof.claims().has("ath"), "a login carries no token");
        assertEquals(b64(sha256(login.body().getBytes(java.nio.charset.StandardCharsets.UTF_8))), proof.claims().path("cdg").asString());
        // The thumbprint inside the signed transcript is the one of the key in the proof.
        byte[] expected = transcript("etvg-login-v2", "localhost", "bob", CHALLENGE, SIGN_PUBLIC_KEY, proof.thumbprint(), SALT, 1, 1, 8192, 1);
        assertTrue(ed25519Verifies(SIGN_PUBLIC_KEY, expected, unb64(json(login.body()).path("signature").asString())));
        assertEquals(client.binding().thumbprint().orElseThrow(), proof.thumbprint());
        // The session the server made is tied to that key, so later requests use the DPoP scheme.
        client.keepalive(session.token()).join();
        Seen keepalive = only(f.stub.requests(), "/v1/auth/keepalive");
        assertEquals("DPoP " + TOKEN, keepalive.header("authorization"));
        assertEquals(b64(sha256(TOKEN.getBytes(java.nio.charset.StandardCharsets.US_ASCII))),
                decodeProof(keepalive.header("dpop")).claims().path("ath").asString());
        assertEquals("bm9uY2UtMg", decodeProof(keepalive.header("dpop")).claims().path("nonce").asString(), "the newest nonce is used");
    }

    @Test
    void aServerNameThatIsNotTheConfiguredHostIsRefusedBeforeAnythingIsSigned() {
        for (String wrong : new String[]{"evil.example", "localhost.evil.example", "local", "localhost:8443", ""}) {
            f.stub.on("POST", "/v2/auth/begin", ok(begin(wrong)));
            ApiClient client = f.client(false);
            ApiException e = failure(() -> service(client).login("bob", PASSWORD.toCharArray()).join());
            // An empty name is not even a well formed answer; every other wrong name is a mismatch.
            assertEquals(wrong.isEmpty() ? Kind.PROTOCOL : Kind.SERVER_ID_MISMATCH, e.kind(), wrong);
        }
        assertEquals(0, count(f.stub.requests(), "/v2/auth/login"), "nothing was signed or sent");
        assertEquals(0, count(f.stub.requests(), "/v1/auth/login"), "and the old login was not tried");
    }

    @Test
    void theServerIdMatchIsCaseInsensitiveAndNothingElse() {
        f.stub.on("POST", "/v2/auth/begin", ok(begin("LOCALHOST")));
        f.stub.on("POST", "/v2/auth/login", ok(loginOk(TOKEN)));
        signedIn(service(f.client(false)).login("bob", PASSWORD.toCharArray()).join());
    }

    @Test
    void theKdfFloorAppliesToTheV2Challenge() {
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost", "bob", 1, 8192)));
        ApiClient strict = new ApiClient(f.config(), new KdfGuard(KdfPolicy.PRODUCTION, null, f.stub.url()), InstallBinding.off(),
                SchemePins.inMemory());
        ApiException e = failure(() -> service(strict).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(Kind.KDF_REJECTED, e.kind());
        assertEquals(0, count(f.stub.requests(), "/v2/auth/login"));
        assertEquals(0, count(f.stub.requests(), "/v1/auth/login"));
    }

    // ------------------------------------------------------------------ no downgrade

    @Test
    void aServerWithoutV2UsesTheOldLoginExactlyAsBefore() {
        f.stub.on("POST", "/v1/auth/prelogin", ok("{\"kdf\":\"argon2id\",\"salt\":\"" + b64(SALT) + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}"));
        f.stub.on("POST", "/v1/auth/login", ok(loginOk(TOKEN)));
        ApiClient client = f.client(false);
        Session session = signedIn(service(client).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(TOKEN, session.token());
        assertTrue(only(f.stub.requests(), "/v1/auth/login").body().contains(V1_AUTH_KEY));
        assertEquals(java.util.Optional.empty(), client.schemePins().get("bob"), "no v2 pin: the account is still on the old login");
    }

    @Test
    void anAccountThatSignedInWithV2NeverFallsBackWhenTheServerDropsV2() {
        ApiClient client = f.client(false);
        client.schemePins().raise("bob", SchemePins.State.V2);
        f.stub.on("POST", "/v2/auth/begin", Reply.json(404, NOT_FOUND));
        ApiException e = failure(() -> service(client).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(Kind.SCHEME_DOWNGRADE, e.kind());
        assertEquals(List.of("/v2/auth/begin"), f.stub.requests().stream().map(Seen::path).toList(),
                "no prelogin and no auth key: nothing from the old login was sent");
    }

    @Test
    void aRefusedV2SignatureOfAV2AccountIsNotAReasonToSendTheAuthKey() {
        ApiClient client = f.client(false);
        client.schemePins().raise("bob", SchemePins.State.V2);
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v2/auth/login", Reply.json(401, INVALID));
        ApiException e = failure(() -> service(client).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(Kind.INVALID_CREDENTIALS, e.kind());
        assertEquals(0, count(f.stub.requests(), "/v1/auth/login"));
    }

    @Test
    void whenBothLoginsAreRefusedTheAnswerIsTheOrdinaryWrongPassword() {
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v2/auth/login", Reply.json(401, INVALID));
        f.stub.on("POST", "/v1/auth/login", Reply.json(401, INVALID));
        ApiException e = failure(() -> service(f.client(false)).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(Kind.INVALID_CREDENTIALS, e.kind());
        assertEquals(1, count(f.stub.requests(), "/v1/auth/login"));
    }

    @Test
    void otherFailuresOfTheV2LoginDoNotFallBackEither() {
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v2/auth/login", Reply.with(429, "{\"ok\":false,\"error\":\"rate_limited\"}", java.util.Map.of("Retry-After", "30", "Content-Type", "application/json")));
        ApiException e = failure(() -> service(f.client(false)).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(Kind.RATE_LIMITED, e.kind());
        assertEquals(0, count(f.stub.requests(), "/v1/auth/login"));
    }

    // ------------------------------------------------------------------ the upgrade

    private AtomicInteger v2Logins;
    private String upgradeBody;

    private void programUpgradeServer(int upgradeStatus) {
        v2Logins = new AtomicInteger();
        f.stub.on("POST", "/v2/auth/begin", ok(begin("localhost")));
        f.stub.handle("POST", "/v2/auth/login", seen -> v2Logins.incrementAndGet() == 1 ? Reply.json(401, INVALID) : ok(loginOk(TOKEN2)));
        f.stub.on("POST", "/v1/auth/login", ok(loginOk(TOKEN)));
        f.stub.on("POST", "/v2/auth/upgrade/begin", ok(begin("localhost")));
        f.stub.handle("POST", "/v2/auth/upgrade", seen -> {
            upgradeBody = seen.body();
            return upgradeStatus == 200 ? ok("{\"ok\":true,\"scheme\":\"V2_PENDING\"}") : Reply.json(upgradeStatus, "{\"ok\":false,\"error\":\"bad_request\"}");
        });
        f.stub.on("POST", "/v1/auth/logout", ok("{\"ok\":true}"));
    }

    @Test
    void afterAnOldLoginTheAccountIsUpgradedAndSignedInWithV2InOneFlow() {
        programUpgradeServer(200);
        ApiClient client = f.client(false);
        LoginService login = service(client);

        Session session = signedIn(login.login("bob", PASSWORD.toCharArray()).join());

        assertEquals(TOKEN2, session.token(), "the session in use is the one from the first v2 sign-in");
        JsonNode upgrade = json(upgradeBody);
        assertEquals(V1_AUTH_KEY, upgrade.path("currentAuthKey").asString());
        assertArrayEquals(SIGN_PUBLIC_KEY, unb64(upgrade.path("publicKey").asString()));
        assertArrayEquals(CHALLENGE, unb64(upgrade.path("challenge").asString()));
        byte[] registerTranscript = transcript("etvg-register-v2", "localhost", "bob", CHALLENGE, SIGN_PUBLIC_KEY, "", SALT, 1, 1, 8192, 1);
        assertTrue(ed25519Verifies(SIGN_PUBLIC_KEY, registerTranscript, unb64(upgrade.path("signature").asString())));
        assertFalse(upgrade.has("mfa"));
        assertEquals("Bearer " + TOKEN, only(f.stub.requests(), "/v2/auth/upgrade").header("authorization"));
        assertEquals(1, count(f.stub.requests(), "/v1/auth/logout"), "the old session is ended");
        assertEquals("Bearer " + TOKEN, only(f.stub.requests(), "/v1/auth/logout").header("authorization"));
        assertEquals(java.util.Optional.of(SchemePins.State.V2), client.schemePins().get("bob"));
        assertFalse(login.upgradeWaitingForCode(session));
    }

    @Test
    void aFailedUpgradeNeverFailsTheSignInAndLeavesTheAccountOnTheOldLogin() {
        programUpgradeServer(400);
        ApiClient client = f.client(false);
        Session session = signedIn(service(client).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(TOKEN, session.token());
        assertEquals(1, count(f.stub.requests(), "/v2/auth/login"), "no first v2 sign-in without a registered key");
        assertEquals(java.util.Optional.empty(), client.schemePins().get("bob"));
        assertEquals(0, count(f.stub.requests(), "/v1/auth/logout"));
    }

    @Test
    void anUpgradeIsNotMadeWhenTheAccountsSettingsChangedDuringSignIn() {
        programUpgradeServer(200);
        f.stub.on("POST", "/v2/auth/upgrade/begin", ok(begin("localhost", "bob", 1, 16384)));
        Session session = signedIn(service(f.client(false)).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(TOKEN, session.token());
        assertEquals(0, count(f.stub.requests(), "/v2/auth/upgrade"), "keys derived with other settings are never registered");
    }

    @Test
    void anUpgradeBeginAnsweredByAnotherServerNameRegistersNothing() {
        programUpgradeServer(200);
        f.stub.on("POST", "/v2/auth/upgrade/begin", ok(begin("evil.example")));
        signedIn(service(f.client(false)).login("bob", PASSWORD.toCharArray()).join());
        assertEquals(0, count(f.stub.requests(), "/v2/auth/upgrade"));
    }

    @Test
    void anAccountWithAnAuthenticatorAppWaitsForAFreshCodeAndWipesTheKeysIfDeclined() {
        programUpgradeServer(200);
        f.stub.on("POST", "/v1/auth/login", ok(mfa("[\"totp\",\"recovery\"]")));
        f.stub.on("POST", "/v1/auth/mfa/verify", ok(loginOk(TOKEN)));
        ApiClient client = f.client(false);
        LoginService login = service(client);

        ApiModels.MfaChallenge challenge = assertInstanceOf(ApiModels.SecondFactorNeeded.class,
                login.login("bob", PASSWORD.toCharArray()).join()).challenge();
        Session session = login.verifySecondFactor(challenge, "totp", "123456").join();

        assertEquals(TOKEN, session.token());
        assertTrue(login.upgradeWaitingForCode(session));
        assertEquals(0, count(f.stub.requests(), "/v2/auth/upgrade"), "no upgrade without the code the server will ask for");

        login.discardPendingUpgrade();
        assertFalse(login.upgradeWaitingForCode(session));
        assertEquals(LoginService.UpgradeStatus.NOT_APPLICABLE, login.upgradeAfterSecondFactor(session, "totp", "654321").join().status());
        assertEquals(0, count(f.stub.requests(), "/v2/auth/upgrade"));
    }

    @Test
    void aFreshCodeFinishesTheUpgradeAndAWrongCodeKeepsTheKeysForAnotherTry() {
        programUpgradeServer(200);
        f.stub.on("POST", "/v1/auth/login", ok(mfa("[\"totp\",\"recovery\"]")));
        f.stub.on("POST", "/v1/auth/mfa/verify", ok(loginOk(TOKEN)));
        AtomicInteger upgrades = new AtomicInteger();
        f.stub.handle("POST", "/v2/auth/upgrade", seen -> {
            upgradeBody = seen.body();
            return upgrades.incrementAndGet() == 1 ? Reply.json(401, INVALID) : ok("{\"ok\":true,\"scheme\":\"V2_PENDING\"}");
        });
        ApiClient client = f.client(false);
        LoginService login = service(client);
        ApiModels.MfaChallenge challenge = assertInstanceOf(ApiModels.SecondFactorNeeded.class,
                login.login("bob", PASSWORD.toCharArray()).join()).challenge();
        Session session = login.verifySecondFactor(challenge, "totp", "123456").join();

        assertEquals(LoginService.UpgradeStatus.WRONG_CODE, login.upgradeAfterSecondFactor(session, "totp", "000000").join().status());
        assertTrue(login.upgradeWaitingForCode(session), "the person can try again");
        LoginService.UpgradeOutcome done = login.upgradeAfterSecondFactor(session, "totp", "111111").join();

        assertEquals(LoginService.UpgradeStatus.UPGRADED, done.status());
        assertEquals(TOKEN2, done.session().token());
        JsonNode mfa = json(upgradeBody).path("mfa");
        assertEquals("totp", mfa.path("method").asString());
        assertEquals("111111", mfa.path("code").asString());
        assertFalse(login.upgradeWaitingForCode(session));
    }
}
