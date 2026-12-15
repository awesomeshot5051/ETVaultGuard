package net.englandtechnologies.crypto.login;

import com.google.crypto.tink.subtle.Ed25519Verify;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The builder produces what the server parser accepts and refuses what it would refuse. */
class DpopProofBuilderTest {

    private static SigningKey key() {
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        return SigningKey.fromSeed(seed);
    }

    private static String decode(String segment) {
        return new String(Base64.getUrlDecoder().decode(segment), StandardCharsets.UTF_8);
    }

    @Test
    void theHeaderAndClaimsHaveExactlyTheMembersTheServerExpects() {
        try (SigningKey key = key()) {
            byte[] body = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
            DpopProofBuilder.Built built = new DpopProofBuilder(key).build("POST", "https://etvg.test", "/v1/auth/logout",
                    "bm9uY2U", "session-token", body);
            String[] parts = built.proof().split("\\.");
            assertEquals(3, parts.length);
            String header = decode(parts[0]);
            assertTrue(header.startsWith("{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\""));
            assertFalse(header.contains("\"d\""));
            String claims = decode(parts[1]);
            Matcher m = Pattern.compile("^\\{\"jti\":\"([A-Za-z0-9_-]{22})\",\"htm\":\"POST\",\"htu\":\"https://etvg.test/v1/auth/logout\","
                    + "\"iat\":(\\d+),\"nonce\":\"bm9uY2U\",\"ath\":\"([A-Za-z0-9_-]{43})\",\"cdg\":\"([A-Za-z0-9_-]{43})\"}$").matcher(claims);
            assertTrue(m.matches(), claims);
            assertEquals(Dpop.digestClaim("session-token".getBytes(StandardCharsets.US_ASCII)), m.group(3));
            assertEquals(Dpop.digestClaim(body), m.group(4));
            assertEquals(Dpop.contentDigestHeader(body), built.contentDigest());
            assertTrue(built.contentDigest().matches("sha-256=:[A-Za-z0-9+/]{43}=:"));
        }
    }

    @Test
    void theSignatureVerifiesWithTheKeyInTheHeader() throws Exception {
        try (SigningKey key = key()) {
            String proof = new DpopProofBuilder(key).build("GET", "https://etvg.test", "/v1/health", null, null, null).proof();
            String[] parts = proof.split("\\.");
            new Ed25519Verify(key.publicKey()).verify(Base64.getUrlDecoder().decode(parts[2]),
                    (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            assertTrue(decode(parts[0]).contains(Base64.getUrlEncoder().withoutPadding().encodeToString(key.publicKey())));
        }
    }

    @Test
    void everyProofHasANewJtiAndIsShortEnough() {
        try (SigningKey key = key()) {
            DpopProofBuilder builder = new DpopProofBuilder(key);
            Set<String> jtis = new HashSet<>();
            for (int i = 0; i < 2000; i++) {
                String proof = builder.build("GET", "https://etvg.test", "/v1/health", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "t", null).proof();
                assertTrue(proof.length() <= 1024);
                Matcher m = Pattern.compile("\"jti\":\"([^\"]+)\"").matcher(decode(proof.split("\\.")[1]));
                assertTrue(m.find());
                assertTrue(jtis.add(m.group(1)), "a jti repeated");
            }
        }
    }

    @Test
    void noBodyMeansNoDigestAndNoCdg() {
        try (SigningKey key = key()) {
            for (byte[] none : new byte[][]{null, new byte[0]}) {
                DpopProofBuilder.Built built = new DpopProofBuilder(key).build("GET", "https://etvg.test", "/v1/health", null, null, none);
                assertNull(built.contentDigest());
                assertFalse(decode(built.proof().split("\\.")[1]).contains("cdg"));
                assertFalse(decode(built.proof().split("\\.")[1]).contains("ath"));
                assertFalse(decode(built.proof().split("\\.")[1]).contains("nonce"));
            }
        }
    }

    @Test
    void aPathThatNeedsEncodingOrIsNotSimpleIsRefused() {
        try (SigningKey key = key()) {
            DpopProofBuilder builder = new DpopProofBuilder(key);
            for (String bad : new String[]{"", "v1/x", "/v1/a b", "/v1/a%20b", "/v1/x?y=1", "/v1/x#f", "//v1/x", "/v1//x", "/v1/../x",
                    "/v1/./x", "/v1/x/..", "/v1/\"x", "/v1/\\x", "/v1/ü", "/v1/x\n"}) {
                assertThrows(IllegalArgumentException.class, () -> builder.build("GET", "https://etvg.test", bad, null, null, null), bad);
            }
            builder.build("GET", "https://etvg.test", "/v1/vault/files/3f2b8d1e-0a5c-4b0e-9d7a-6c1f5a8e2b90", null, null, null);
        }
    }

    @Test
    void badMethodOriginAndNonceAreRefused() {
        try (SigningKey key = key()) {
            DpopProofBuilder builder = new DpopProofBuilder(key);
            assertThrows(IllegalArgumentException.class, () -> builder.build("get", "https://etvg.test", "/v1/x", null, null, null));
            assertThrows(IllegalArgumentException.class, () -> builder.build("GET", "https://etvg.test/", "/v1/x", null, null, null));
            assertThrows(IllegalArgumentException.class, () -> builder.build("GET", "ftp://etvg.test", "/v1/x", null, null, null));
            assertThrows(IllegalArgumentException.class, () -> builder.build("GET", "https://etvg.test\"", "/v1/x", null, null, null));
            assertThrows(IllegalArgumentException.class, () -> builder.build("GET", "https://etvg.test", "/v1/x", "a\"b", null, null));
            assertThrows(IllegalArgumentException.class, () -> builder.build("GET", "https://etvg.test", "/v1/x", "", null, null));
        }
    }

    /**
     * Writes proofs of many shapes to build/client-proofs.txt (one per line, tab separated: proof, htm, htu, nonce, ath, cdg,
     * thumbprint, with "-" for an absent claim). The server repo's ClientBuiltProofsTest feeds that file to the real
     * {@code DpopProofParser} when ETVG_CLIENT_PROOFS points at it, and checks every claim.
     */
    @Test
    void exportsAProofCorpusForTheServerParser() throws Exception {
        SecureRandom random = new SecureRandom();
        String[] methods = {"GET", "POST", "PUT", "PATCH", "DELETE"};
        String[] paths = {"/v1/health", "/v1/auth/logout", "/v1/vault/slots", "/v2/auth/login", "/v1/admin/users",
                "/v1/vault/files/3f2b8d1e-0a5c-4b0e-9d7a-6c1f5a8e2b90", "/v1/account/mfa/totp/begin"};
        StringBuilder lines = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            try (SigningKey key = key()) {
                byte[] body = random.nextBoolean() ? null : new byte[random.nextInt(0, 2000)];
                if (body != null) {
                    random.nextBytes(body);
                }
                String nonce = random.nextBoolean() ? null : Dpop.base64Url(random.generateSeed(24));
                String token = random.nextBoolean() ? null : Dpop.base64Url(random.generateSeed(32));
                String method = methods[random.nextInt(methods.length)];
                String path = paths[random.nextInt(paths.length)];
                DpopProofBuilder.Built built = new DpopProofBuilder(key).build(method, "https://api.example.net", path, nonce, token, body);
                lines.append(built.proof()).append('\t').append(method).append('\t').append("https://api.example.net").append(path)
                        .append('\t').append(nonce == null ? "-" : nonce).append('\t')
                        .append(token == null ? "-" : Dpop.digestClaim(token.getBytes(StandardCharsets.US_ASCII))).append('\t')
                        .append(body == null || body.length == 0 ? "-" : Dpop.digestClaim(body)).append('\t')
                        .append(key.thumbprint()).append('\n');
            }
        }
        java.nio.file.Path out = java.nio.file.Path.of("build", "client-proofs.txt");
        java.nio.file.Files.createDirectories(out.getParent());
        java.nio.file.Files.writeString(out, lines.toString());
        assertTrue(java.nio.file.Files.size(out) > 100_000);
    }

    @Test
    void aHostileNonceIsRefusedBeforeItCanReachTheJson() {
        try (SigningKey key = key()) {
            DpopProofBuilder builder = new DpopProofBuilder(key);
            String[] hostile = {"a\"b", "a\\b", "a\nb", "a\u0000b", "a\u001fb", "a b", "a\u007fb", "a\u00e9b", "a\u2028b",
                    "x\",\"ath\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "x\"}", "x\",\"cdg\":\"y", "{\"nonce\":\"x\"}",
                    "a.b", "a+b", "a/b", "a=b", "A".repeat(65), ""};
            for (String nonce : hostile) {
                assertThrows(IllegalArgumentException.class,
                        () -> builder.build("GET", "https://etvg.test", "/v1/health", nonce, null, null), nonce);
            }
            // Everything a real server nonce can be is accepted: base64url, up to 64 characters.
            builder.build("GET", "https://etvg.test", "/v1/health", "A".repeat(64), null, null);
            builder.build("GET", "https://etvg.test", "/v1/health", "abc-DEF_012", null, null);
        }
    }

    @Test
    void aHostileTokenOrBodyCannotAddAMemberBecauseOnlyItsDigestIsWritten() {
        try (SigningKey key = key()) {
            DpopProofBuilder builder = new DpopProofBuilder(key);
            String token = "t\",\"cdg\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"x\":\"";
            byte[] body = "\",\"nonce\":\"evil".getBytes(StandardCharsets.UTF_8);
            String claims = decode(builder.build("POST", "https://etvg.test", "/v1/x", "bm9uY2U", token, body).proof().split("\\.")[1]);
            // Exactly the members jti, htm, htu, iat, nonce, ath, cdg, once each, and nothing from the token or body in the text.
            assertTrue(claims.matches("^\\{\"jti\":\"[A-Za-z0-9_-]{22}\",\"htm\":\"POST\",\"htu\":\"https://etvg.test/v1/x\",\"iat\":\\d+,"
                    + "\"nonce\":\"bm9uY2U\",\"ath\":\"[A-Za-z0-9_-]{43}\",\"cdg\":\"[A-Za-z0-9_-]{43}\"\\}$"), claims);
            assertFalse(claims.contains("evil"));
            assertFalse(claims.contains("\"x\""));
            assertEquals(Dpop.digestClaim(token.getBytes(StandardCharsets.US_ASCII)),
                    Pattern.compile("\"ath\":\"([^\"]+)\"").matcher(claims).results().findFirst().orElseThrow().group(1));
        }
    }

    @Test
    void aHostileOriginIsRefused() {
        try (SigningKey key = key()) {
            DpopProofBuilder builder = new DpopProofBuilder(key);
            for (String origin : new String[]{"https://a\"b", "https://a\\b", "https://a\nb", "https://a b", "https://a\u00e9b",
                    "https://a.test\",\"jti\":\"x", "https://a.test/path", "https://a.test?q=1", "https://a.test#f", "https://a.test\n", "https://a.test\r\n", "https://", "https://a.test:", "https://a.test:123456", "https://user@a.test", ""}) {
                assertThrows(IllegalArgumentException.class, () -> builder.build("GET", origin, "/v1/x", null, null, null), origin);
            }
        }
    }

    @Test
    void nothingSecretAppearsInToString() {
        try (SigningKey key = key()) {
            DpopProofBuilder.Built built = new DpopProofBuilder(key).build("GET", "https://etvg.test", "/v1/x", null, null, null);
            assertFalse(built.toString().contains(built.proof()));
            assertEquals("SigningKey[redacted]", key.toString());
        }
    }
}
