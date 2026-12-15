package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.KdfPolicy;
import net.englandtechnologies.crypto.login.SigningKey;
import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.api.StubServer.Seen;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Optional;
import java.util.concurrent.CompletionException;

import static net.englandtechnologies.vaultApp.api.V2Fixture.*;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Registration and account creation with the v2 login, and the explicit fallback to the old one for a server that has no v2. */
class RegisterV2FlowTest {

    private static final String DEFAULTS = "{\"kdf\":\"argon2id\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final String BEGIN = "{\"ok\":true,\"scheme\":\"sig\",\"version\":1,\"serverId\":\"localhost\",\"username\":\"newbie\","
            + "\"challenge\":\"" + b64(CHALLENGE) + "\",\"expiresInSeconds\":60}";
    private static final String NOT_FOUND = "{\"ok\":false,\"error\":\"not_found\"}";
    private static final String PASSWORD_NEW = "a brand new passphrase";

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

    private AccountService service(ApiClient client) {
        return new AccountService(client, f.crypto);
    }

    private static ApiException failure(Runnable run) {
        return (ApiException) assertThrows(CompletionException.class, run::run).getCause();
    }

    private void verifyBody(JsonNode body, String thumbprint) {
        byte[] salt = unb64(body.path("salt").asString());
        byte[] publicKey = unb64(body.path("publicKey").asString());
        // the key is the one the password gives for the salt that was sent
        try (net.englandtechnologies.crypto.DerivedKeys keys = net.englandtechnologies.crypto.ClientKeyDerivation.derive(PASSWORD_NEW.toCharArray(), salt,
                new net.englandtechnologies.crypto.KdfParameters(1, 8192, 1));
             SigningKey expected = SigningKey.fromSeed(keys.signSeedCopy())) {
            assertArrayEquals(expected.publicKey(), publicKey);
        }
        byte[] transcript = transcript("etvg-register-v2", "localhost", "newbie", CHALLENGE, publicKey, thumbprint, salt, 1, 1, 8192, 1);
        assertTrue(ed25519Verifies(publicKey, transcript, unb64(body.path("signature").asString())), "the key signs the transcript");
        assertArrayEquals(CHALLENGE, unb64(body.path("challenge").asString()));
    }

    @Test
    void anAccountIsRegisteredWithAPublicKeyAndASignatureAndNoAuthKey() {
        f.stub.on("POST", "/v2/auth/register/begin", ok(BEGIN));
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        f.stub.on("POST", "/v2/auth/register", ok("{\"ok\":true,\"status\":\"ACTIVE\"}"));
        ApiClient client = f.client(false);
        char[] password = PASSWORD_NEW.toCharArray();

        String status = service(client).register("newbie", "New Bie", "newbie@example.test", password).join();

        assertEquals("ACTIVE", status);
        Seen seen = only(f.stub.requests(), "/v2/auth/register");
        JsonNode body = json(seen.body());
        verifyBody(body, "");
        assertEquals("newbie@example.test", body.path("email").asString());
        assertEquals("New Bie", body.path("displayName").asString());
        assertFalse(body.has("authKey"), seen.body());
        for (Seen s : f.stub.requests()) {
            assertFalse(s.path().startsWith("/v1/register") || s.body().contains("authKey") || s.body().contains(PASSWORD_NEW), s.path());
        }
        assertEquals(Optional.of(SchemePins.State.V2), client.schemePins().get("newbie"), "the V2 pin is written on success");
        assertEquals(0, count(f.stub.requests(), "/v1/register"));
        for (char c : password) {
            assertEquals('\0', c, "the password array is wiped");
        }
    }

    @Test
    void whenTheServerBindsTheKeyThumbprintOfTheRequestIsSigned() {
        f.stub.on("POST", "/v2/auth/register/begin", withNonce(ok(BEGIN), "bm9uY2UtMQ"));
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        f.stub.on("POST", "/v2/auth/register", ok("{\"ok\":true,\"status\":\"PENDING\"}"));
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        InstallBinding binding = InstallBinding.withKey(SigningKey.fromSeed(seed));
        ApiClient client = f.client(binding, SchemePins.inMemory());

        assertEquals("PENDING", service(client).register("newbie", "New Bie", "newbie@example.test", PASSWORD_NEW.toCharArray()).join());

        Seen seen = only(f.stub.requests(), "/v2/auth/register");
        Decoded proof = decodeProof(seen.header("dpop"));
        assertTrue(proof.signatureOk());
        assertEquals(b64(sha256(seen.body().getBytes(java.nio.charset.StandardCharsets.UTF_8))), proof.claims().path("cdg").asString());
        verifyBody(json(seen.body()), proof.thumbprint());
    }

    @Test
    void aServerNameThatIsNotTheConfiguredHostIsRefusedBeforeAnythingIsDerivedOrSent() {
        f.stub.on("POST", "/v2/auth/register/begin", ok(BEGIN.replace("\"localhost\"", "\"evil.example\"")));
        ApiClient client = f.client(false);
        ApiException e = failure(() -> service(client).register("newbie", "N", "n@example.test", PASSWORD_NEW.toCharArray()).join());
        assertEquals(Kind.SERVER_ID_MISMATCH, e.kind());
        assertEquals(1, f.stub.requests().size(), "only the challenge request: no defaults, no register, no old registration");
        assertEquals(Optional.empty(), client.schemePins().get("newbie"));
    }

    @Test
    void theKdfFloorAppliesToTheDefaultsAndNothingIsSent() {
        f.stub.on("POST", "/v2/auth/register/begin", ok(BEGIN));
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        ApiClient strict = new ApiClient(f.config(), new KdfGuard(KdfPolicy.PRODUCTION, null, f.stub.url()), InstallBinding.off(), SchemePins.inMemory());
        ApiException e = failure(() -> service(strict).register("newbie", "N", "n@example.test", PASSWORD_NEW.toCharArray()).join());
        assertEquals(Kind.KDF_REJECTED, e.kind());
        assertEquals(0, count(f.stub.requests(), "/v2/auth/register"));
        assertEquals(0, count(f.stub.requests(), "/v1/register"));
    }

    // ------------------------------------------------------------------ the explicit fallback

    @Test
    void aServerWithNoV2RegistrationGetsTheOldRegistrationAndNoPin() {
        f.stub.on("POST", "/v2/auth/register/begin", Reply.json(404, NOT_FOUND));
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        f.stub.on("POST", "/v1/register", ok("{\"ok\":true,\"status\":\"ACTIVE\"}"));
        ApiClient client = f.client(false);

        assertEquals("ACTIVE", service(client).register("newbie", "New Bie", "newbie@example.test", PASSWORD_NEW.toCharArray()).join());

        JsonNode body = json(only(f.stub.requests(), "/v1/register").body());
        assertTrue(body.has("authKey"), "the old registration sends the auth key, as it always did");
        assertFalse(body.has("publicKey"));
        assertEquals(0, count(f.stub.requests(), "/v2/auth/register"));
        assertEquals(Optional.empty(), client.schemePins().get("newbie"), "it is a V1 account until its first sign-in upgrades it");
    }

    @Test
    void anyOtherFailureOfTheV2PathNeverFallsBackToTheOldRegistration() {
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        f.stub.on("POST", "/v1/register", ok("{\"ok\":true,\"status\":\"ACTIVE\"}"));
        int[][] cases = {{400, 0}, {429, 0}, {500, 0}, {403, 0}};
        for (int[] c : cases) {
            f.stub.on("POST", "/v2/auth/register/begin", Reply.json(c[0], "{\"ok\":false,\"error\":\"x\"}"));
            ApiClient client = f.client(false);
            ApiException e = failure(() -> service(client).register("newbie", "N", "n@example.test", PASSWORD_NEW.toCharArray()).join());
            assertTrue(e.kind() != Kind.UNSUPPORTED, "status " + c[0]);
        }
        // the challenge is fine but the registration itself is refused
        f.stub.on("POST", "/v2/auth/register/begin", ok(BEGIN));
        f.stub.on("POST", "/v2/auth/register", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_credentials\"}"));
        ApiClient client = f.client(false);
        assertEquals(Kind.INVALID_CREDENTIALS, failure(() -> service(client).register("newbie", "N", "n@example.test", PASSWORD_NEW.toCharArray()).join()).kind());
        f.stub.on("POST", "/v2/auth/register", Reply.json(404, NOT_FOUND));
        assertEquals(Kind.UNSUPPORTED, failure(() -> service(client).register("newbie", "N", "n@example.test", PASSWORD_NEW.toCharArray()).join()).kind(),
                "a 404 from the registration itself (not from the challenge) is an error, not a reason to send an auth key");
        assertEquals(0, count(f.stub.requests(), "/v1/register"), "the old registration was never used");
        assertEquals(Optional.empty(), client.schemePins().get("newbie"));
    }

    // ------------------------------------------------------------------ an administrator creates an account

    @Test
    void anAdministratorCreatesAV2AccountUnderABoundSession() {
        f.stub.on("POST", "/v2/auth/register/begin", ok(BEGIN));
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        f.stub.on("POST", "/v2/users", ok("{\"ok\":true,\"user\":{\"id\":\"u2\",\"username\":\"newbie\",\"displayName\":\"New Bie\",\"role\":\"USER\"}}"));
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        InstallBinding binding = InstallBinding.withKey(SigningKey.fromSeed(seed));
        ApiClient client = f.client(binding, SchemePins.inMemory());
        binding.acceptNonce("bm9uY2UtMQ");
        binding.markBound(TOKEN);

        ApiModels.CreatedUser created = service(client).createUser(TOKEN, ApiModels.Role.USER, true, "newbie", "New Bie", null, PASSWORD_NEW.toCharArray()).join();

        assertEquals("newbie", created.username());
        Seen seen = only(f.stub.requests(), "/v2/users");
        assertEquals("DPoP " + TOKEN, seen.header("authorization"));
        Decoded proof = decodeProof(seen.header("dpop"));
        assertTrue(proof.signatureOk());
        JsonNode body = json(seen.body());
        assertEquals("USER", body.path("role").asString());
        assertEquals("ACTIVE", body.path("status").asString());
        assertFalse(body.has("authKey"));
        verifyBody(body, proof.thumbprint());
        assertEquals(Optional.of(SchemePins.State.V2), client.schemePins().get("newbie"));
        assertEquals(0, count(f.stub.requests(), "/v1/users"));
    }

    @Test
    void anAdministratorCreatesAnOldAccountOnlyForAServerWithNoV2() {
        f.stub.on("POST", "/v2/auth/register/begin", Reply.json(404, NOT_FOUND));
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        f.stub.on("POST", "/v1/users", ok("{\"ok\":true,\"user\":{\"id\":\"u2\",\"username\":\"newbie\",\"displayName\":\"N\",\"role\":\"ADMIN\"}}"));
        ApiClient client = f.client(false);
        service(client).createUser(TOKEN, ApiModels.Role.ADMIN, false, "newbie", "N", "n@example.test", PASSWORD_NEW.toCharArray()).join();
        JsonNode body = json(only(f.stub.requests(), "/v1/users").body());
        assertTrue(body.has("authKey"));
        assertEquals("DISABLED", body.path("status").asString());
        assertEquals("Bearer " + TOKEN, only(f.stub.requests(), "/v1/users").header("authorization"));
    }
}
