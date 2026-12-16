package net.englandtechnologies.crypto.login;

import com.google.crypto.tink.subtle.Ed25519Verify;
import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.KdfParameters;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks the client against known answers that were produced by an independent implementation (Python with OpenSSL and
 * libargon2, see verify_login_v2.py). The same literals are in the server's tests: its golden login transcript and
 * signature, and the DPoP proof its {@code DpopProofParser} must accept. So a change on either side that breaks
 * compatibility fails a test here or there. RFC 8032 section 7.1 and RFC 8037 appendix A.3 values are included.
 */
class LoginV2VectorsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final Properties V = new Properties();

    @BeforeAll
    static void load() throws Exception {
        try (InputStream in = LoginV2VectorsTest.class.getResourceAsStream("/login-v2-vectors.properties")) {
            V.load(in);
        }
    }

    private static String v(String key) {
        String value = V.getProperty(key);
        assertTrue(value != null, "missing vector " + key);
        return value;
    }

    private static byte[] bytes(String key) {
        return HEX.parseHex(v(key));
    }

    private static final byte[] CHALLENGE = new byte[32];

    static {
        for (int i = 0; i < 32; i++) {
            CHALLENGE[i] = (byte) i;
        }
    }

    // ------------------------------------------------------------------ key derivation

    @Test
    void theSignSeedAndPublicKeyComeFromTheSameMasterAsTheAuthKey() {
        try (DerivedKeys keys = ClientKeyDerivation.derive(v("kdf.password").toCharArray(), bytes("kdf.salt"),
                new KdfParameters(1, 8192, 1))) {
            assertEquals(v("kdf.authKey"), keys.authKeyText());
            byte[] seed = keys.signSeedCopy();
            assertEquals(v("kdf.signSeed"), HEX.formatHex(seed));
            try (SigningKey key = SigningKey.fromSeed(seed)) {
                assertEquals(v("kdf.signPublicKey"), HEX.formatHex(key.publicKey()));
            }
        }
    }

    @Test
    void theSignSeedIsIndependentOfTheAuthAndEncryptionKeys() {
        try (DerivedKeys keys = ClientKeyDerivation.derive(v("kdf.password").toCharArray(), bytes("kdf.salt"),
                new KdfParameters(1, 8192, 1))) {
            String seed = HEX.formatHex(keys.signSeedCopy());
            assertTrue(!seed.equals(HEX.formatHex(keys.encKeyCopy())));
            assertTrue(!java.util.Arrays.equals(java.util.Base64.getUrlDecoder().decode(keys.authKeyText()), keys.signSeedCopy()));
        }
    }

    @Test
    void fromSeedWipesTheCallersArray() {
        byte[] seed = bytes("rfc8032.test1.seed");
        SigningKey.fromSeed(seed).close();
        assertEquals(0, HEX.formatHex(seed).chars().filter(c -> c != '0').count());
    }

    // ------------------------------------------------------------------ RFC 8032 and RFC 8037

    @Test
    void rfc8032Test1AndTest2() throws Exception {
        try (SigningKey one = SigningKey.fromSeed(bytes("rfc8032.test1.seed"))) {
            assertEquals(v("rfc8032.test1.public"), HEX.formatHex(one.publicKey()));
            assertEquals(v("rfc8032.test1.signatureOfEmpty"), HEX.formatHex(one.sign(new byte[0])));
        }
        try (SigningKey two = SigningKey.fromSeed(bytes("rfc8032.test2.seed"))) {
            assertEquals(v("rfc8032.test2.public"), HEX.formatHex(two.publicKey()));
            byte[] signature = two.sign(new byte[]{0x72});
            assertEquals(v("rfc8032.test2.signatureOf72"), HEX.formatHex(signature));
            new Ed25519Verify(two.publicKey()).verify(signature, new byte[]{0x72});
        }
    }

    @Test
    void theThumbprintIsTheRfc8037AppendixA3Value() {
        try (SigningKey one = SigningKey.fromSeed(bytes("rfc8032.test1.seed"))) {
            assertEquals(v("rfc8037.a3.thumbprint"), one.thumbprint());
            assertEquals(43, one.thumbprint().length());
        }
    }

    // ------------------------------------------------------------------ transcripts

    private static byte[] login(String thumbprint) {
        return LoginTranscript.encode(LoginTranscript.Purpose.LOGIN, 1, "sig", "api.example.test", "alice", CHALLENGE,
                bytes("kdf.signPublicKey"), thumbprint, bytes("kdf.salt"), new LoginTranscript.Kdf(1, 1, 8192, 1));
    }

    @Test
    void theLoginTranscriptAndItsSignatureMatchTheIndependentImplementation() throws Exception {
        assertEquals(v("login.transcript.unbound"), HEX.formatHex(login("")));
        assertEquals(v("login.transcript.bound"), HEX.formatHex(login(v("login.installThumbprint"))));
        try (DerivedKeys keys = ClientKeyDerivation.derive(v("kdf.password").toCharArray(), bytes("kdf.salt"),
                new KdfParameters(1, 8192, 1)); SigningKey key = SigningKey.fromSeed(keys.signSeedCopy())) {
            assertEquals(v("login.signature.unbound"), HEX.formatHex(key.sign(login(""))));
            assertEquals(v("login.signature.bound"), HEX.formatHex(key.sign(login(v("login.installThumbprint")))));
        }
    }

    @Test
    void theServersGoldenTranscriptsAreReproducedByteForByte() throws Exception {
        byte[] salt = bytes("kdf.salt");
        byte[] publicKey = bytes("rfc8032.test1.public");
        LoginTranscript.Kdf kdf = new LoginTranscript.Kdf(1, 3, 65536, 4);
        byte[] login = LoginTranscript.encode(LoginTranscript.Purpose.LOGIN, 1, "sig", "api.example.test", "alice",
                CHALLENGE, publicKey, "", salt, kdf);
        byte[] reauth = LoginTranscript.encode(LoginTranscript.Purpose.REAUTH, 1, "sig", "api.example.test", "alice",
                CHALLENGE, publicKey, "A".repeat(43), salt, kdf);
        assertEquals(v("golden.login.transcript"), HEX.formatHex(login));
        assertEquals(v("golden.reauth.transcript"), HEX.formatHex(reauth));
        try (SigningKey key = SigningKey.fromSeed(bytes("rfc8032.test1.seed"))) {
            assertEquals(v("golden.login.signature"), HEX.formatHex(key.sign(login)));
        }
    }

    @Test
    void everyPurposeHasItsOwnLabelSoNoSignatureCanBeReused() {
        byte[] pk = bytes("kdf.signPublicKey");
        LoginTranscript.Kdf kdf = new LoginTranscript.Kdf(1, 1, 8192, 1);
        byte[] a = LoginTranscript.encode(LoginTranscript.Purpose.LOGIN, 1, "sig", "s", "alice", CHALLENGE, pk, "", bytes("kdf.salt"), kdf);
        byte[] b = LoginTranscript.encode(LoginTranscript.Purpose.REAUTH, 1, "sig", "s", "alice", CHALLENGE, pk, "", bytes("kdf.salt"), kdf);
        byte[] c = LoginTranscript.encode(LoginTranscript.Purpose.REGISTER, 1, "sig", "s", "alice", CHALLENGE, pk, "", bytes("kdf.salt"), kdf);
        assertTrue(!java.util.Arrays.equals(a, b) && !java.util.Arrays.equals(b, c) && !java.util.Arrays.equals(a, c));
    }

    // ------------------------------------------------------------------ DPoP proofs

    /** The same bytes 0, 1, 2, ... for every request, so the jti is the one the Python script used. */
    private static final class CountingRandom extends SecureRandom {
        private static final long serialVersionUID = 1L;

        @Override
        public void nextBytes(byte[] bytes) {
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) i;
            }
        }
    }

    private static DpopProofBuilder builder(SigningKey key) {
        Clock clock = Clock.fixed(Instant.ofEpochSecond(Long.parseLong(v("dpop.iat"))), ZoneOffset.UTC);
        return new DpopProofBuilder(key, clock, new CountingRandom());
    }

    @Test
    void theClientBuildsTheExactProofTheIndependentImplementationBuilt() {
        try (SigningKey key = SigningKey.fromSeed(bytes("rfc8032.test1.seed"))) {
            DpopProofBuilder.Built withBody = builder(key).build("PUT", "https://etvg.test", "/v1/vault/slots",
                    v("dpop.nonce"), v("dpop.token"), v("dpop.body").getBytes(StandardCharsets.UTF_8));
            assertEquals(v("dpop.proof"), withBody.proof());
            assertEquals(v("dpop.contentDigest"), withBody.contentDigest());
            DpopProofBuilder.Built bare = builder(key).build("GET", "https://etvg.test", "/v1/health", null, null, null);
            assertEquals(v("dpop.proofNoTokenNoBody"), bare.proof());
            assertNull(bare.contentDigest());
        }
    }
}
