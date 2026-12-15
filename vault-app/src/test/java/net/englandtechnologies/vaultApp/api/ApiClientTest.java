package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.config.AppConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * How the client reads what a server says. Each test programs the stub with a realistic answer
 * (including the ones that went wrong in practice, such as a server that does not know a path)
 * and checks the client turns it into the right typed result or error.
 */
class ApiClientTest {

    private static final String SALT = "AAECAwQFBgcICQoLDA0ODw"; // bytes 0..15
    private static final String PRELOGIN_OK =
            "{\"kdf\":\"argon2id\",\"salt\":\"" + SALT + "\",\"iterations\":3,\"memoryKiB\":65536,\"parallelism\":4,\"version\":1}";

    private StubServer stub;
    private ApiClient client;

    @BeforeEach
    void start() throws Exception {
        stub = new StubServer();
        client = new ApiClient(AppConfig.of(stub.url(), Duration.ofSeconds(5), Duration.ofSeconds(5), stub.certificate()));
    }

    @AfterEach
    void stop() throws Exception {
        stub.close();
    }

    private static ApiException failure(CompletableFuture<?> call) {
        CompletionException e = assertThrows(CompletionException.class, call::join);
        return (ApiException) e.getCause();
    }

    // ------------------------------------------------------------ error mapping

    @Test
    void anUnknownPathIsReportedAsUnsupported() {
        // This is what an out-of-date server answers for an endpoint it does not have.
        ApiException e = failure(client.admin().listUsers("t"));
        assertEquals(Kind.UNSUPPORTED, e.kind());
    }

    @Test
    void wrongMethodIsUnsupportedToo() {
        stub.on("GET", "/v1/admin/users", Reply.json(405, "{\"ok\":false,\"error\":\"method_not_allowed\"}"));
        assertEquals(Kind.UNSUPPORTED, failure(client.admin().listUsers("t")).kind());
    }

    @Test
    void invalidCredentialsIsDistinctFromInvalidSession() {
        stub.on("POST", "/v1/auth/login", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        stub.on("POST", "/v1/auth/keepalive", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_session\"}"));
        assertEquals(Kind.INVALID_CREDENTIALS, failure(client.login("bob", "k")).kind());
        assertEquals(Kind.INVALID_SESSION, failure(client.keepalive("t")).kind());
    }

    @Test
    void rateLimitCarriesTheWaitTime() {
        stub.on("POST", "/v1/auth/login", Reply.with(429, "{\"ok\":false,\"error\":\"rate_limited\"}",
                Map.of("Content-Type", "application/json", "Retry-After", "7")));
        ApiException e = failure(client.login("bob", "k"));
        assertEquals(Kind.RATE_LIMITED, e.kind());
        assertEquals(7, e.retryAfterSeconds());
    }

    @Test
    void rateLimitWaitDefaultsAndIsCapped() {
        stub.on("POST", "/v1/auth/login", Reply.json(429, "{\"ok\":false,\"error\":\"rate_limited\"}"));
        assertEquals(60, failure(client.login("bob", "k")).retryAfterSeconds());
        stub.on("POST", "/v1/auth/login", Reply.with(429, "{\"ok\":false,\"error\":\"rate_limited\"}",
                Map.of("Content-Type", "application/json", "Retry-After", "999999")));
        assertEquals(3600, failure(client.login("bob", "k")).retryAfterSeconds());
    }

    @Test
    void serverErrorsMeanUnavailableEvenWithAnHtmlBody() {
        stub.on("GET", "/v1/health", Reply.json(503, "{\"status\":\"FAILED\"}"));
        assertEquals(Kind.SERVER_UNAVAILABLE, failure(client.health()).kind());
        stub.on("GET", "/v1/health", Reply.with(502, "<html>Bad gateway</html>", Map.of("Content-Type", "text/html")));
        assertEquals(Kind.SERVER_UNAVAILABLE, failure(client.health()).kind());
    }

    @Test
    void forbiddenAndConflictsAreMapped() {
        stub.on("POST", "/v1/users", Reply.json(403, "{\"ok\":false,\"error\":\"forbidden\"}"));
        stub.on("POST", "/v1/auth/change-username", Reply.json(409, "{\"ok\":false,\"error\":\"username_taken\"}"));
        stub.on("POST", "/v1/admin/access/permissions", Reply.json(409, "{\"ok\":false,\"error\":\"permission_exists\"}"));
        stub.on("PATCH", "/v1/admin/users/u1", Reply.json(400, "{\"ok\":false,\"error\":\"bad_request\"}"));
        assertEquals(Kind.FORBIDDEN, failure(client.createUser("t", ApiModels.Role.USER, true,
                new ApiModels.NewAccount("a", "A", new byte[16], new net.englandtechnologies.crypto.KdfParameters(3, 65536, 4), 1, "k"))).kind());
        assertEquals(Kind.USERNAME_TAKEN, failure(client.admin().changeUsername("t", "x")).kind());
        assertEquals(Kind.PERMISSION_EXISTS, failure(client.admin().createPermission("t", "a.b", "d")).kind());
        assertEquals(Kind.BAD_REQUEST, failure(client.admin().updateUser("t", "u1", ApiModels.Role.ADMIN, null)).kind());
    }

    @Test
    void aNonJsonAnswerIsAProtocolErrorThatNamesWhatCameBack() {
        // Roughly what a web server or Cloudflare page in front of the wrong host looks like.
        stub.on("GET", "/v1/health", Reply.with(404, "<html>404 Not Found</html>",
                Map.of("Content-Type", "text/html", "Server", "cloudflare")));
        ApiException e = failure(client.health());
        assertEquals(Kind.PROTOCOL, e.kind());
        assertTrue(e.getMessage().contains("HTTP 404"));
        assertTrue(e.getMessage().contains("text/html"));
        assertTrue(e.getMessage().contains("cloudflare"));
    }

    @Test
    void redirectsAreNeverFollowed() {
        stub.on("GET", "/v1/health", Reply.with(302, "", Map.of("Location", "http://evil.example/")));
        assertEquals(Kind.PROTOCOL, failure(client.health()).kind());
        assertEquals(1, stub.requests().size());
    }

    @Test
    void anOversizedAnswerIsRefused() {
        stub.on("GET", "/v1/health", Reply.json(200, "{\"status\":\"" + "x".repeat(70 * 1024) + "\"}"));
        assertEquals(Kind.TRANSPORT, failure(client.health()).kind());
    }

    @Test
    void aCertificateThatIsNotTrustedIsATlsError() throws Exception {
        ApiClient strict = new ApiClient(AppConfig.of(stub.url(), Duration.ofSeconds(5), Duration.ofSeconds(5), null));
        assertEquals(Kind.TLS, failure(strict.health()).kind());
    }

    @Test
    void anUnreachableServerIsATransportError() throws Exception {
        String url = stub.url();
        stub.close(); // nothing listens on that port any more
        ApiClient plain = new ApiClient(AppConfig.of(url, Duration.ofSeconds(2), Duration.ofSeconds(2), null));
        assertEquals(Kind.TRANSPORT, failure(plain.health()).kind());
    }

    // ------------------------------------------------------------ parsing

    @Test
    void healthReportsOnline() {
        stub.on("GET", "/v1/health", Reply.json(200, "{\"status\":\"ONLINE\"}"));
        assertTrue(client.health().join());
    }

    @Test
    void preloginIsParsedAndValidated() {
        stub.on("POST", "/v1/auth/prelogin", Reply.json(200, PRELOGIN_OK));
        ApiModels.Prelogin pre = client.prelogin("Bob").join();
        assertEquals(16, pre.salt().length);
        assertEquals(3, pre.params().iterations());
        assertEquals(65536, pre.params().memoryKiB());
        assertEquals(4, pre.params().parallelism());
        assertEquals(1, pre.version());
    }

    @Test
    void preloginParametersOutsideTheContractAreRefused() {
        String[] bad = {
                PRELOGIN_OK.replace("\"iterations\":3", "\"iterations\":99"),
                PRELOGIN_OK.replace("\"memoryKiB\":65536", "\"memoryKiB\":2000000000"),
                PRELOGIN_OK.replace("\"parallelism\":4", "\"parallelism\":0"),
                PRELOGIN_OK.replace("argon2id", "pbkdf2"),
                PRELOGIN_OK.replace(SALT, "AAEC"),
                PRELOGIN_OK.replace(SALT, "not base64 !!"),
                "{\"kdf\":\"argon2id\"}",
        };
        for (String body : bad) {
            stub.on("POST", "/v1/auth/prelogin", Reply.json(200, body));
            assertEquals(Kind.PROTOCOL, failure(client.prelogin("bob")).kind(), body);
        }
    }

    @Test
    void loginResponseIsParsedIncludingRoleAndActions() {
        stub.on("POST", "/v1/auth/login", Reply.json(200, "{\"ok\":true,\"token\":\"" + "T".repeat(43) + "\",\"expiresAt\":1795694869383,"
                + "\"idleTimeoutSeconds\":900,\"user\":{\"id\":\"u1\",\"username\":\"bob\",\"displayName\":\"Bob\","
                + "\"mustChangePassword\":true,\"role\":\"ADMIN\"},\"allowedActions\":[\"users.create\",\"logs.view\"]}"));
        ApiModels.LoginResult login = (ApiModels.LoginResult) client.login("bob", "k").join();
        assertEquals("bob", login.user().username());
        assertEquals(ApiModels.Role.ADMIN, login.user().role());
        assertTrue(login.user().mustChangePassword());
        assertEquals(Duration.ofSeconds(900), login.idleTimeout());
        assertEquals(java.util.List.of("users.create", "logs.view"), login.allowedActions());
        assertFalse(login.toString().contains("TTTT"), "the token must not appear in toString");
    }

    @Test
    void anUnknownRoleNeverGrantsAnything() {
        stub.on("POST", "/v1/auth/login", Reply.json(200, "{\"ok\":true,\"token\":\"t\",\"expiresAt\":1,"
                + "\"idleTimeoutSeconds\":900,\"user\":{\"id\":\"u1\",\"username\":\"bob\",\"displayName\":\"Bob\","
                + "\"role\":\"GOD\"},\"allowedActions\":[]}"));
        assertEquals(ApiModels.Role.USER, ((ApiModels.LoginResult) client.login("bob", "k").join()).user().role());
    }

    @Test
    void aLoginWithoutATokenIsAProtocolError() {
        stub.on("POST", "/v1/auth/login", Reply.json(200, "{\"ok\":true}"));
        assertEquals(Kind.PROTOCOL, failure(client.login("bob", "k")).kind());
    }

    @Test
    void accessEntriesIncludeTheCustomFlag() {
        stub.on("GET", "/v1/admin/access/templates/user", Reply.json(200, "{\"ok\":true,\"name\":\"user\",\"attributes\":["
                + "{\"key\":\"can.files.manage\",\"description\":\"Files\",\"granted\":true,\"fromTemplate\":false,\"custom\":false},"
                + "{\"key\":\"can.reports.view\",\"description\":\"Reports\",\"granted\":false,\"fromTemplate\":false,\"custom\":true}]}"));
        var entries = client.admin().templateAccess("t", "user").join();
        assertEquals(2, entries.size());
        assertTrue(entries.get(0).granted());
        assertTrue(entries.get(1).custom());
    }

    @Test
    void theUserAccessScreenGetsEntriesAndCustomSets() {
        stub.on("GET", "/v1/admin/access/users/u1", Reply.json(200, "{\"ok\":true,\"name\":\"bob\",\"attributes\":["
                + "{\"key\":\"can.files.manage\",\"description\":\"Files\",\"granted\":false,\"fromTemplate\":true,\"custom\":false}],"
                + "\"templates\":[{\"name\":\"Auditors\",\"assigned\":true},{\"name\":\"Helpers\",\"assigned\":false}]}"));
        var access = client.admin().userAccess("t", "u1").join();
        assertEquals(1, access.entries().size());
        assertTrue(access.entries().get(0).fromTemplate());
        assertFalse(access.entries().get(0).granted(), "revoked for this user although the template grants it");
        assertEquals(2, access.templates().size());
        assertTrue(access.templates().get(0).assigned());
        assertFalse(access.templates().get(1).assigned());
    }

    @Test
    void permissionSetCallsUseTheDocumentedPathsAndBodies() {
        stub.on("GET", "/v1/admin/access/templates", Reply.json(200, "{\"ok\":true,\"templates\":[{\"name\":\"user\",\"assigned\":false},{\"name\":\"Night Shift\",\"assigned\":false}]}"));
        stub.on("POST", "/v1/admin/access/templates", Reply.json(200, "{\"ok\":true}"));
        stub.on("POST", "/v1/admin/access/templates/delete", Reply.json(200, "{\"ok\":true}"));
        stub.on("PUT", "/v1/admin/access/users/u1/templates", Reply.json(200, "{\"ok\":true}"));
        var api = client.admin();
        assertEquals(java.util.List.of("user", "Night Shift"), api.listTemplates("t").join().stream().map(ApiModels.TemplateRef::name).toList());
        api.createTemplate("t", "Night Shift", java.util.List.of("can.logs.view", "can.files.manage")).join();
        assertEquals("{\"name\":\"Night Shift\",\"granted\":[\"can.logs.view\",\"can.files.manage\"]}", stub.last().body());
        api.deleteTemplate("t", "Night Shift").join();
        // The name is in the body, never in the address (a space would need encoding there).
        assertEquals("/v1/admin/access/templates/delete", stub.last().path());
        assertEquals("{\"name\":\"Night Shift\"}", stub.last().body());
        api.setUserTemplates("t", "u1", java.util.List.of("Night Shift")).join();
        assertEquals("{\"templates\":[\"Night Shift\"]}", stub.last().body());
    }

    @Test
    void aTakenSetNameIsReported() {
        stub.on("POST", "/v1/admin/access/templates", Reply.json(409, "{\"ok\":false,\"error\":\"template_exists\"}"));
        assertEquals(Kind.TEMPLATE_EXISTS, failure(client.admin().createTemplate("t", "admin", java.util.List.of())).kind());
    }

    @Test
    void registrationInfoCarriesTheModeAndThePasswordPolicy() {
        stub.on("GET", "/v1/registration/status", Reply.json(200, "{\"ok\":true,\"mode\":\"APPROVAL\",\"policy\":{\"minLength\":14,"
                + "\"maxLength\":64,\"requireUppercase\":true,\"requireNumber\":false,\"requireSpecial\":true,\"minEntropyBits\":50,\"expirationDays\":30}}"));
        var info = client.registrationInfo().join();
        assertTrue(info.isOpen());
        assertTrue(info.needsApproval());
        assertEquals(14, info.policy().minLength());
        assertTrue(info.policy().requireSpecial());
        assertEquals(50, info.policy().minEntropyBits());
    }

    @Test
    void aClosedOrUnreadableRegistrationStatusIsNeverOpen() {
        stub.on("GET", "/v1/registration/status", Reply.json(200, "{\"ok\":true,\"mode\":\"DISABLED\",\"policy\":{}}"));
        assertFalse(client.registrationInfo().join().isOpen());
        stub.on("GET", "/v1/registration/status", Reply.json(200, "{\"ok\":true,\"mode\":\"SOMETHING\"}"));
        assertFalse(client.registrationInfo().join().isOpen(), "an unknown mode must not open registration");
    }

    @Test
    void anOldServerWithoutRegistrationAnswersWithAnErrorSoTheButtonIsNotOffered() {
        // Nothing is programmed for the path, which is what a server that predates registration answers.
        assertEquals(Kind.UNSUPPORTED, failure(client.registrationInfo()).kind());
    }

    @Test
    void registrationClosedIsItsOwnError() {
        stub.on("POST", "/v1/register", Reply.json(403, "{\"ok\":false,\"error\":\"registration_closed\"}"));
        assertEquals(Kind.REGISTRATION_CLOSED, failure(client.register(new ApiModels.NewAccount("a", "A", new byte[16],
                new net.englandtechnologies.crypto.KdfParameters(3, 65536, 4), 1, "k"))).kind());
    }

    @Test
    void userListIsParsed() {
        stub.on("GET", "/v1/admin/users", Reply.json(200, "{\"ok\":true,\"users\":["
                + "{\"id\":\"u1\",\"username\":\"root\",\"displayName\":\"Root\",\"role\":\"SUPERADMIN\",\"status\":\"ACTIVE\",\"lastLoginAt\":1000},"
                + "{\"id\":\"u2\",\"username\":\"bob\",\"displayName\":\"Bob\",\"role\":\"USER\",\"status\":\"DISABLED\",\"lastLoginAt\":null}]}"));
        var users = client.admin().listUsers("t").join();
        assertEquals(ApiModels.Role.SUPERADMIN, users.get(0).role());
        assertEquals(1000L, users.get(0).lastLoginAt());
        assertNull(users.get(1).lastLoginAt());
        assertFalse(users.get(1).isEnabled());
    }

    // ------------------------------------------------------------ what the client sends

    @Test
    void requestsCarryTheBearerTokenAndJsonContentType() {
        stub.on("POST", "/v1/auth/keepalive", Reply.json(200, "{\"ok\":true,\"expiresAt\":1,\"idleTimeoutSeconds\":900,\"allowedActions\":[]}"));
        stub.on("POST", "/v1/auth/login", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        client.keepalive("TOKEN123").join();
        assertEquals("Bearer TOKEN123", stub.last().header("authorization"));
        assertEquals("0", stub.last().header("content-length"));
        failure(client.login("bob", "KEY"));
        assertEquals("application/json", stub.last().header("content-type"));
        assertNull(stub.last().header("authorization"));
        assertTrue(stub.last().body().contains("\"authKey\":\"KEY\""));
    }

    @Test
    void methodsAndPathsMatchTheContract() {
        for (String[] r : new String[][]{{"GET", "/v1/admin/users"}, {"PATCH", "/v1/admin/users/u1"}, {"DELETE", "/v1/admin/users/u1"},
                {"POST", "/v1/admin/access/templates/update"}, {"POST", "/v1/admin/access/permissions"},
                {"POST", "/v1/admin/access/permissions/delete"}, {"PUT", "/v1/system/policy"},
                {"POST", "/v1/account/messages/take"}, {"POST", "/v1/account/deletion-request"}}) {
            stub.on(r[0], r[1], Reply.json(200, "{\"ok\":true}"));
        }
        var api = client.admin();
        api.listUsers("t").join();
        api.updateUser("t", "u1", null, "DISABLED").join();
        api.deleteUser("t", "u1").join();
        api.setTemplateAccess("t", "user", java.util.List.of("can.x")).join();
        api.createPermission("t", "reports.view", "Reports").join();
        api.deletePermission("t", "reports.view").join();
        api.setPolicy("t", net.englandtechnologies.passwords.PasswordPolicy.defaults()).join();
        api.takeMessages("t").join();
        api.requestDeletion("t", null).join();
        assertEquals(9, stub.requests().size());
        assertTrue(stub.requests().stream().noneMatch(s -> s.header("authorization") == null));
        var patch = stub.requests().get(1);
        assertEquals("{\"status\":\"DISABLED\"}", patch.body());
    }

    @Test
    void pathSegmentsAreEncoded() {
        stub.on("DELETE", "/v1/admin/users/a b", Reply.json(200, "{\"ok\":true}"));
        client.admin().deleteUser("t", "a b").join();
        assertEquals("/v1/admin/users/a b", stub.last().path());
    }
}
