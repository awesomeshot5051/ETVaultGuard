package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.config.AppConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The login, account and password flows end to end against a stub server that checks what the
 * client really sends. The important property: the password never leaves the machine, and the key
 * that does is the one from the published test vectors.
 */
class LoginFlowTest {

    /** Authentication key for "correct horse battery staple", salt 00..0f, t=1 m=8192 p=1 (contract vector 2). */
    private static final String VECTOR_KEY = "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8";
    private static final String PRELOGIN = "{\"kdf\":\"argon2id\",\"salt\":\"AAECAwQFBgcICQoLDA0ODw\","
            + "\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final String DEFAULTS = "{\"kdf\":\"argon2id\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final String LOGIN_OK = "{\"ok\":true,\"token\":\"" + "T".repeat(43) + "\",\"expiresAt\":4102444800000,"
            + "\"idleTimeoutSeconds\":900,\"user\":{\"id\":\"u1\",\"username\":\"bob\",\"displayName\":\"Bob\","
            + "\"mustChangePassword\":false,\"role\":\"USER\"},\"allowedActions\":[\"files.manage\"]}";

    private StubServer stub;
    private ApiClient client;
    private ExecutorService crypto;

    @BeforeEach
    void start() throws Exception {
        stub = new StubServer();
        client = new ApiClient(AppConfig.of(stub.url(), Duration.ofSeconds(10), Duration.ofSeconds(10), stub.certificate()));
        crypto = Executors.newSingleThreadExecutor();
    }

    @AfterEach
    void stop() throws Exception {
        crypto.shutdownNow();
        stub.close();
    }

    @Test
    void loginSendsTheDerivedKeyAndNeverThePassword() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        char[] password = "correct horse battery staple".toCharArray();

        Session session = signedIn(new LoginService(client, crypto).login("bob", password).join());

        assertEquals("bob", session.user().username());
        assertEquals(ApiModels.Role.USER, session.user().role());
        var login = stub.requests().stream().filter(r -> r.path().equals("/v1/auth/login")).findFirst().orElseThrow();
        assertTrue(login.body().contains("\"authKey\":\"" + VECTOR_KEY + "\""), login.body());
        for (var r : stub.requests()) {
            assertFalse(r.body().contains("correct horse"), "the password must never be sent: " + r.body());
        }
        assertFalse(session.toString().contains("TTTT"), "the token must not appear in toString");
    }

    @Test
    void thePasswordArrayIsWipedWhenLoginSucceeds() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        char[] password = "correct horse battery staple".toCharArray();
        new LoginService(client, crypto).login("bob", password).join();
        assertTrue(allZero(password));
    }

    @Test
    void thePasswordArrayIsWipedWhenLoginFails() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        stub.on("POST", "/v1/auth/login", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        char[] password = "a wrong password here".toCharArray();
        CompletionException e = assertThrows(CompletionException.class,
                () -> new LoginService(client, crypto).login("bob", password).join());
        assertEquals(Kind.INVALID_CREDENTIALS, ((ApiException) e.getCause()).kind());
        assertTrue(allZero(password));
    }

    @Test
    void thePasswordArrayIsWipedWhenTheServerIsUnreachable() throws Exception {
        String url = stub.url();
        stub.close();
        ApiClient gone = new ApiClient(AppConfig.of(url, Duration.ofSeconds(2), Duration.ofSeconds(2), null));
        char[] password = "never leaves this machine".toCharArray();
        assertThrows(CompletionException.class, () -> new LoginService(gone, crypto).login("bob", password).join());
        assertTrue(allZero(password));
    }

    @Test
    void aHostileServerCannotMakeTheClientDoAbsurdWork() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN.replace("\"memoryKiB\":8192", "\"memoryKiB\":2000000000")));
        char[] password = "correct horse battery staple".toCharArray();
        CompletionException e = assertThrows(CompletionException.class,
                () -> new LoginService(client, crypto).login("bob", password).join());
        assertEquals(Kind.PROTOCOL, ((ApiException) e.getCause()).kind());
        assertTrue(stub.requests().stream().noneMatch(r -> r.path().equals("/v1/auth/login")), "no login must follow");
    }

    @Test
    void createUserSendsSaltParametersAndKeyButNoPassword() {
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/users", Reply.json(200, "{\"ok\":true,\"user\":{\"id\":\"u9\",\"username\":\"newbie\","
                + "\"displayName\":\"New B\",\"role\":\"ADMIN\"}}"));
        char[] password = "a brand new passphrase".toCharArray();

        var created = new AccountService(client, crypto)
                .createUser("TOK", ApiModels.Role.ADMIN, false, "newbie", "New B", null, password).join();

        assertEquals(ApiModels.Role.ADMIN, created.role());
        var request = stub.last();
        assertEquals("/v1/users", request.path());
        assertEquals("Bearer TOK", request.header("authorization"));
        String body = request.body();
        assertTrue(body.contains("\"role\":\"ADMIN\"") && body.contains("\"status\":\"DISABLED\""), body);
        assertTrue(body.contains("\"iterations\":1") && body.contains("\"memoryKiB\":8192") && body.contains("\"parallelism\":1"), body);
        assertTrue(body.matches(".*\"salt\":\"[A-Za-z0-9_-]{22}\".*"), body);
        assertTrue(body.matches(".*\"authKey\":\"[A-Za-z0-9_-]{43}\".*"), body);
        assertFalse(body.contains("passphrase"), body);
        assertTrue(allZero(password));
    }

    @Test
    void twoAccountsWithTheSamePasswordGetDifferentSaltsAndKeys() {
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/users", Reply.json(200, "{\"ok\":true,\"user\":{\"id\":\"u\",\"username\":\"x\",\"displayName\":\"x\",\"role\":\"USER\"}}"));
        var service = new AccountService(client, crypto);
        service.createUser("T", ApiModels.Role.USER, true, "one", "One", null, "the very same password".toCharArray()).join();
        String first = stub.last().body();
        service.createUser("T", ApiModels.Role.USER, true, "two", "Two", null, "the very same password".toCharArray()).join();
        String second = stub.last().body();
        assertFalse(extract(first, "salt").equals(extract(second, "salt")));
        assertFalse(extract(first, "authKey").equals(extract(second, "authKey")));
    }

    @Test
    void registeringSendsAKeyAndNoPasswordNoRoleAndNoSession() {
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/register", Reply.json(200, "{\"ok\":true,\"status\":\"PENDING\"}"));
        char[] password = "my own chosen passphrase".toCharArray();

        String status = new AccountService(client, crypto).register("newcomer", "New Comer", "new@example.com", password).join();

        assertEquals("PENDING", status);
        var request = stub.last();
        assertEquals("/v1/register", request.path());
        assertEquals(null, request.header("authorization"), "registration needs no session");
        String body = request.body();
        assertFalse(body.contains("passphrase"), "the password must never be sent: " + body);
        assertFalse(body.contains("\"role\""), "a registering client must not ask for a role: " + body);
        assertTrue(body.matches(".*\"salt\":\"[A-Za-z0-9_-]{22}\".*"), body);
        assertTrue(body.matches(".*\"authKey\":\"[A-Za-z0-9_-]{43}\".*"), body);
        assertTrue(body.contains("\"username\":\"newcomer\"") && body.contains("\"displayName\":\"New Comer\""), body);
        assertTrue(allZero(password));
    }

    @Test
    void aClosedRegistrationWipesThePasswordToo() {
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/register", Reply.json(403, "{\"ok\":false,\"error\":\"registration_closed\"}"));
        char[] password = "my own chosen passphrase".toCharArray();
        CompletionException e = assertThrows(CompletionException.class,
                () -> new AccountService(client, crypto).register("newcomer", "New Comer", "new@example.com", password).join());
        assertEquals(Kind.REGISTRATION_CLOSED, ((ApiException) e.getCause()).kind());
        assertTrue(allZero(password));
    }

    @Test
    void aSuperAdminCannotBeCreatedFromTheClient() {
        char[] password = "irrelevant password".toCharArray();
        var future = new AccountService(client, crypto).createUser("T", ApiModels.Role.SUPERADMIN, true, "x", "x", null, password);
        assertThrows(CompletionException.class, future::join);
        assertTrue(allZero(password));
        assertTrue(stub.requests().isEmpty());
    }

    @Test
    void changePasswordProvesTheOldKeyAndSendsANewSaltAndKey() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/auth/change-password", Reply.json(200, "{\"ok\":true}"));
        Session session = loggedIn();
        char[] oldPassword = "correct horse battery staple".toCharArray();
        char[] newPassword = "an entirely different one".toCharArray();

        new PasswordService(client, crypto).changePassword(session, oldPassword, newPassword).join();

        var request = stub.last();
        assertEquals("/v1/auth/change-password", request.path());
        assertTrue(request.body().contains("\"currentAuthKey\":\"" + VECTOR_KEY + "\""), request.body());
        assertTrue(request.body().matches(".*\"newAuthKey\":\"[A-Za-z0-9_-]{43}\".*"), request.body());
        assertFalse(request.body().contains("entirely"), request.body());
        assertFalse(request.body().contains("correct horse"), request.body());
        assertTrue(allZero(oldPassword) && allZero(newPassword));
    }

    @Test
    void aWrongOldPasswordSurfacesAsInvalidCredentials() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        stub.on("GET", "/v1/kdf/defaults", Reply.json(200, DEFAULTS));
        stub.on("POST", "/v1/auth/change-password", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        Session session = loggedIn();
        CompletionException e = assertThrows(CompletionException.class, () -> new PasswordService(client, crypto)
                .changePassword(session, "not the old one".toCharArray(), "something new entirely".toCharArray()).join());
        assertEquals(Kind.INVALID_CREDENTIALS, ((ApiException) e.getCause()).kind());
    }

    @Test
    void switchUserProvesTheSuperAdminPassword() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN));
        stub.on("POST", "/v1/admin/switch-user", Reply.json(200, LOGIN_OK));
        Session actor = loggedIn();
        char[] password = "correct horse battery staple".toCharArray();

        Session switched = new SwitchUserService(client, client.admin(), crypto).switchTo(actor, "target-id", password).join();

        assertEquals("bob", switched.user().username());
        var request = stub.last();
        assertTrue(request.body().contains("\"targetUserId\":\"target-id\""), request.body());
        assertTrue(request.body().contains("\"currentAuthKey\":\"" + VECTOR_KEY + "\""), request.body());
        assertTrue(allZero(password));
    }

    // ------------------------------------------------------------ helpers

    private Session loggedIn() {
        stub.on("POST", "/v1/auth/login", Reply.json(200, LOGIN_OK));
        return signedIn(new LoginService(client, crypto).login("bob", "correct horse battery staple".toCharArray()).join());
    }

    private static boolean allZero(char[] chars) {
        char[] zeros = new char[chars.length];
        return Arrays.equals(chars, zeros);
    }

    private static String extract(String json, String field) {
        int i = json.indexOf("\"" + field + "\":\"") + field.length() + 4;
        return json.substring(i, json.indexOf('"', i));
    }

    private static Session signedIn(ApiModels.LoginStep step) {
        return ((ApiModels.SignedIn) step).session();
    }
}
