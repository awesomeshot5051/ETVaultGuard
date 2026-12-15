package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.login.SigningKey;
import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.api.StubServer.Seen;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;

import static net.englandtechnologies.vaultApp.api.V2Fixture.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the client attaches to every request, and what it does with the server's nonce and errors, checked against what the stub
 * really received (decoded independently of the client).
 */
class BindingTransportTest {

    private static final String KEEPALIVE = "{\"expiresAt\":4102444800000,\"idleTimeoutSeconds\":900,\"allowedActions\":[]}";
    private static final String NONCE_DEMAND = "{\"ok\":false,\"error\":\"use_dpop_nonce\"}";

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

    private static SigningKey newKey() {
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        return SigningKey.fromSeed(seed);
    }

    /** A client whose server has shown it binds (it sent a nonce) and whose TOKEN is tied to the key. */
    private ApiClient boundClient(InstallBinding binding) {
        ApiClient client = f.client(binding, SchemePins.inMemory());
        binding.acceptNonce("bm9uY2UtMQ");
        binding.markBound(TOKEN);
        return client;
    }

    private static Reply nonceDemand(String freshNonce) {
        return withNonce(Reply.json(401, NONCE_DEMAND), freshNonce);
    }

    // ------------------------------------------------------------------ the nonce

    @Test
    void aNonceDemandIsAnsweredWithExactlyOneRetryWithANewProofAndTheSameBody() {
        AtomicInteger calls = new AtomicInteger();
        f.stub.handle("PUT", "/v1/system/policy", seen -> calls.incrementAndGet() == 1 ? nonceDemand("ZnJlc2gtbm9uY2U") : ok("{\"ok\":true}"));
        ApiClient client = boundClient(InstallBinding.withKey(newKey()));

        client.call("PUT", "/v1/system/policy", TOKEN, "{\"a\":\"é\"}").join();

        List<Seen> seen = f.stub.requests();
        assertEquals(2, seen.size());
        Decoded first = decodeProof(seen.get(0).header("dpop"));
        Decoded second = decodeProof(seen.get(1).header("dpop"));
        assertEquals("bm9uY2UtMQ", first.claims().path("nonce").asString());
        assertEquals("ZnJlc2gtbm9uY2U", second.claims().path("nonce").asString());
        assertTrue(first.signatureOk() && second.signatureOk());
        assertTrue(!first.claims().path("jti").asString().equals(second.claims().path("jti").asString()), "a new jti for the retry");
        assertEquals(seen.get(0).body(), seen.get(1).body());
        assertEquals(seen.get(0).header("content-digest"), seen.get(1).header("content-digest"));
        assertEquals(first.claims().path("cdg").asString(), second.claims().path("cdg").asString());
    }

    @Test
    void aSecondNonceDemandInARowIsAnErrorAndIsNotRetried() {
        f.stub.handle("POST", "/v1/auth/keepalive", seen -> nonceDemand("ZnJlc2gtbm9uY2U"));
        ApiClient client = boundClient(InstallBinding.withKey(newKey()));
        CompletionException e = assertThrows(CompletionException.class, () -> client.keepalive(TOKEN).join());
        assertEquals(Kind.PROTOCOL, ((ApiException) e.getCause()).kind());
        assertEquals(2, f.stub.requests().size(), "one try and exactly one retry");
    }

    @Test
    void theNonceIsReadFromEveryResponseIncludingErrors() {
        f.stub.on("GET", "/v1/system/policy", withNonce(Reply.json(403, "{\"ok\":false,\"error\":\"forbidden\"}"), "ZXJyb3Itbm9uY2U"));
        InstallBinding binding = InstallBinding.withKey(newKey());
        ApiClient client = boundClient(binding);
        assertThrows(CompletionException.class, () -> client.call("GET", "/v1/system/policy", TOKEN, null).join());
        assertEquals("ZXJyb3Itbm9uY2U", binding.nonce());
    }

    @Test
    void aNonceThatIsNotBase64UrlOrTooLongIsIgnored() {
        InstallBinding binding = InstallBinding.withKey(newKey());
        for (String bad : new String[]{"a b", "a\"b", "a.b", "", "A".repeat(65)}) {
            binding.acceptNonce(bad);
        }
        assertFalse(binding.serverBinds());
        assertNull(binding.nonce());
    }

    // ------------------------------------------------------------------ what is attached

    @Test
    void aBoundSessionUsesTheDpopSchemeAndAProofThatNamesExactlyWhatIsSent() {
        f.stub.on("PUT", "/v1/vault/slots", ok("{\"ok\":true}"));
        InstallBinding binding = InstallBinding.withKey(newKey());
        ApiClient client = boundClient(binding);
        String body = "{\"slots\":\"café ☃\"}";

        client.call("PUT", "/v1/vault/slots", TOKEN, body).join();

        Seen seen = f.stub.last();
        assertEquals("DPoP " + TOKEN, seen.header("authorization"));
        Decoded proof = decodeProof(seen.header("dpop"));
        assertTrue(proof.signatureOk());
        assertEquals(Set.of("typ", "alg", "jwk"), names(proof.header()));
        assertEquals(Set.of("kty", "crv", "x"), names(proof.header().path("jwk")));
        assertEquals(Set.of("jti", "htm", "htu", "iat", "nonce", "ath", "cdg"), names(proof.claims()));
        assertEquals("PUT", proof.claims().path("htm").asString());
        assertEquals(f.stub.url() + "/v1/vault/slots", proof.claims().path("htu").asString(),
                "htu is the configured origin plus the path, never a Host header");
        assertEquals(b64(sha256(TOKEN.getBytes(StandardCharsets.US_ASCII))), proof.claims().path("ath").asString());
        // The digest is over the bytes that were really sent, non-ASCII included.
        byte[] sent = seen.body().getBytes(StandardCharsets.UTF_8);
        assertEquals(body, seen.body());
        assertEquals(b64(sha256(sent)), proof.claims().path("cdg").asString());
        assertEquals("sha-256=:" + Base64.getEncoder().encodeToString(sha256(sent)) + ":", seen.header("content-digest"));
        assertTrue(Math.abs(proof.claims().path("iat").asLong() - Instant.now().getEpochSecond()) < 30);
        assertEquals(binding.thumbprint().orElseThrow(), proof.thumbprint());
    }

    @Test
    void aRequestWithoutABodyHasNoContentDigestAndNoCdg() {
        f.stub.on("POST", "/v1/auth/keepalive", ok(KEEPALIVE));
        ApiClient client = boundClient(InstallBinding.withKey(newKey()));
        client.keepalive(TOKEN).join();
        Seen seen = f.stub.last();
        assertNull(seen.header("content-digest"));
        assertFalse(decodeProof(seen.header("dpop")).claims().has("cdg"));
    }

    @Test
    void everyProofHasANewJti() {
        f.stub.on("POST", "/v1/auth/keepalive", ok(KEEPALIVE));
        ApiClient client = boundClient(InstallBinding.withKey(newKey()));
        for (int i = 0; i < 25; i++) {
            client.keepalive(TOKEN).join();
        }
        Set<String> jtis = new HashSet<>();
        for (Seen s : f.stub.requests()) {
            assertTrue(jtis.add(decodeProof(s.header("dpop")).claims().path("jti").asString()));
        }
        assertEquals(25, jtis.size());
    }

    @Test
    void aQueryIsSentButIsNotPartOfHtu() {
        f.stub.on("GET", "/v1/admin/users", ok("{\"users\":[]}"));
        ApiClient client = boundClient(InstallBinding.withKey(newKey()));
        client.call("GET", "/v1/admin/users?limit=5&offset=10", TOKEN, null).join();
        Seen seen = f.stub.last();
        assertEquals("limit=5&offset=10", seen.query());
        assertEquals(f.stub.url() + "/v1/admin/users", decodeProof(seen.header("dpop")).claims().path("htu").asString());
    }

    @Test
    void aPathThatWouldNeedPercentEncodingIsRefusedAndNothingIsSent() {
        InstallBinding binding = InstallBinding.withKey(newKey());
        ApiClient client = boundClient(binding);
        for (String path : new String[]{"/v1/account/mfa/passkeys/a b/delete", "/v1/x/%2e%2e/y", "/v1/x//y", "/v1/é"}) {
            CompletionException e = assertThrows(CompletionException.class, () -> client.call("POST", path, TOKEN, null).join(), path);
            assertEquals(Kind.PROTOCOL, ((ApiException) e.getCause()).kind(), path);
        }
        assertEquals(0, f.stub.requests().size());
    }

    @Test
    void aTokenThatIsNotBoundGoesOutAsBearerWithNoProofEvenWhileTheServerBinds() {
        f.stub.on("POST", "/v1/auth/keepalive", ok(KEEPALIVE));
        InstallBinding binding = InstallBinding.withKey(newKey());
        ApiClient client = f.client(binding, SchemePins.inMemory());
        binding.acceptNonce("bm9uY2UtMQ");
        client.keepalive(TOKEN2).join();
        Seen seen = f.stub.last();
        assertEquals("Bearer " + TOKEN2, seen.header("authorization"));
        assertNull(seen.header("dpop"));
    }

    @Test
    void withoutAKeyOrWithoutAServerNonceNoProofIsSent() {
        f.stub.on("POST", "/v1/auth/keepalive", ok(KEEPALIVE));
        ApiClient noKey = f.client(InstallBinding.off(), SchemePins.inMemory());
        noKey.binding().acceptNonce("bm9uY2UtMQ");
        noKey.keepalive(TOKEN).join();
        assertNull(f.stub.last().header("dpop"));

        InstallBinding keyOnly = InstallBinding.withKey(newKey());
        ApiClient noNonce = f.client(keyOnly, SchemePins.inMemory());
        noNonce.keepalive(TOKEN).join();
        assertNull(f.stub.last().header("dpop"), "a server that never sent DPoP-Nonce does not bind");
        assertEquals("Bearer " + TOKEN, f.stub.last().header("authorization"));
    }

    @Test
    void requestsThatAreNotSignInsCarryNoProofWithoutAToken() {
        f.stub.on("GET", "/v1/health", withNonce(ok("{\"status\":\"ONLINE\"}"), "bm9uY2UtMQ"));
        f.stub.on("POST", "/v1/auth/prelogin", ok("{\"kdf\":\"argon2id\",\"salt\":\"" + b64(SALT)
                + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}"));
        ApiClient client = f.client(InstallBinding.withKey(newKey()), SchemePins.inMemory());
        client.health().join();
        client.prelogin("bob").join();
        for (Seen s : f.stub.requests()) {
            assertNull(s.header("dpop"), s.path());
        }
        assertTrue(client.binding().serverBinds(), "but the health answer taught the client that the server binds");
    }

    // ------------------------------------------------------------------ errors

    @Test
    void aRefusedProofOnAComputerWhoseClockIsOffSaysToCheckTheClockAndIsNotRetried() {
        f.stub.on("POST", "/v1/auth/keepalive", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_dpop_proof\"}"));
        for (long offsetSeconds : new long[]{600, -600}) {
            f.stub.requests();
            Clock off = Clock.offset(Clock.systemUTC(), Duration.ofSeconds(offsetSeconds));
            ApiClient client = boundClient(InstallBinding.withKey(newKey(), off));
            int before = f.stub.requests().size();
            ApiException e = (ApiException) assertThrows(CompletionException.class, () -> client.keepalive(TOKEN).join()).getCause();
            assertEquals(Kind.CLOCK_SKEW, e.kind());
            assertTrue(e.getMessage().toLowerCase().contains("check your system clock"), e.getMessage());
            assertTrue(e.getMessage().contains(offsetSeconds > 0 ? "ahead" : "behind"), e.getMessage());
            assertEquals(1, f.stub.requests().size() - before, "no silent retry");
        }
    }

    @Test
    void aRefusedProofWithACorrectClockIsReportedAsARefusalAndIsNotRetried() {
        f.stub.on("POST", "/v1/auth/keepalive", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_dpop_proof\"}"));
        ApiClient client = boundClient(InstallBinding.withKey(newKey()));
        ApiException e = (ApiException) assertThrows(CompletionException.class, () -> client.keepalive(TOKEN).join()).getCause();
        assertEquals(Kind.BINDING_REJECTED, e.kind());
        assertEquals(1, f.stub.requests().size());
    }

    @Test
    void bindingRequiredIsItsOwnError() {
        f.stub.on("POST", "/v1/auth/keepalive", Reply.json(403, "{\"ok\":false,\"error\":\"binding_required\"}"));
        ApiClient client = f.client(InstallBinding.off(), SchemePins.inMemory());
        ApiException e = (ApiException) assertThrows(CompletionException.class, () -> client.keepalive(TOKEN).join()).getCause();
        assertEquals(Kind.BINDING_REQUIRED, e.kind());
    }

    @Test
    void anErrorMessageNeverContainsTheTokenOrTheProof() {
        f.stub.on("POST", "/v1/auth/keepalive", Reply.json(401, "{\"ok\":false,\"error\":\"invalid_dpop_proof\"}"));
        ApiClient client = boundClient(InstallBinding.withKey(newKey()));
        ApiException e = (ApiException) assertThrows(CompletionException.class, () -> client.keepalive(TOKEN).join()).getCause();
        String proof = f.stub.last().header("dpop");
        assertFalse(e.toString().contains(TOKEN) || e.toString().contains(proof));
    }

    private static Set<String> names(tools.jackson.databind.JsonNode node) {
        Set<String> names = new HashSet<>();
        node.properties().forEach(e -> names.add(e.getKey()));
        return names;
    }
}
