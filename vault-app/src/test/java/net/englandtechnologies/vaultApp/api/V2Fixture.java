package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.login.FileInstallKeyStore;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.api.StubServer.Seen;
import net.englandtechnologies.vaultApp.config.AppConfig;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Shared pieces of the v2 client tests. Everything that checks what the client sent is written here independently of the
 * client's own code: the transcript is rebuilt by hand, signatures are verified with the JDK, and proofs are decoded with plain
 * Base64 and JSON. The known answers are the ones the Python script verify_login_v2.py derived (OpenSSL, libargon2).
 */
final class V2Fixture implements AutoCloseable {

    /** "correct horse battery staple", salt 00..0f, Argon2id t=1 m=8192 p=1: the contract vector 2. */
    static final String PASSWORD = "correct horse battery staple";
    static final String V1_AUTH_KEY = "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8";
    /** The login public key HKDF(master, "etvg-sign-v2") of that password, derived by verify_login_v2.py. */
    static final byte[] SIGN_PUBLIC_KEY = HexFormat.of().parseHex("bcb407d09bcfb6eb3c139750d24c7b1ed1ce7c3134043826a879aa9efa6106b6");
    static final byte[] SALT = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f");
    static final byte[] CHALLENGE = new byte[32];
    static final String TOKEN = "T".repeat(43);
    static final String TOKEN2 = "U".repeat(43);

    static {
        for (int i = 0; i < 32; i++) {
            CHALLENGE[i] = (byte) i;
        }
    }

    static final JsonMapper JSON = JsonMapper.builder().build();

    final StubServer stub;
    final ExecutorService crypto = Executors.newSingleThreadExecutor();
    final Path directory;

    V2Fixture(Path directory) throws Exception {
        this.stub = new StubServer();
        this.directory = directory;
    }

    AppConfig config() {
        return AppConfig.of(stub.url(), Duration.ofSeconds(10), Duration.ofSeconds(10), stub.certificate());
    }

    /** A client with an install key in the temp folder and in-memory scheme pins. */
    ApiClient client(boolean withKey) {
        InstallBinding binding = withKey ? InstallBinding.open(new FileInstallKeyStore(directory.resolve("install"))) : InstallBinding.off();
        return new ApiClient(config(), KdfGuard.permissive(), binding, SchemePins.inMemory());
    }

    ApiClient client(InstallBinding binding, SchemePins pins) {
        return new ApiClient(config(), KdfGuard.permissive(), binding, pins);
    }

    @Override
    public void close() throws Exception {
        crypto.shutdownNow();
        stub.close();
    }

    // ------------------------------------------------------------------ answers

    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String begin(String serverId, String username, int iterations, int memory) {
        return "{\"ok\":true,\"scheme\":\"sig\",\"version\":1,\"serverId\":\"" + serverId + "\",\"username\":\"" + username
                + "\",\"challenge\":\"" + b64(CHALLENGE) + "\",\"expiresInSeconds\":60,\"kdf\":\"argon2id\",\"salt\":\"" + b64(SALT)
                + "\",\"iterations\":" + iterations + ",\"memoryKiB\":" + memory + ",\"parallelism\":1,\"kdfVersion\":1}";
    }

    static String begin(String serverId) {
        return begin(serverId, "bob", 1, 8192);
    }

    static String loginOk(String token) {
        return "{\"ok\":true,\"token\":\"" + token + "\",\"expiresAt\":4102444800000,\"idleTimeoutSeconds\":900,\"user\":{\"id\":\"u1\","
                + "\"username\":\"bob\",\"displayName\":\"Bob\",\"mustChangePassword\":false,\"role\":\"USER\"},"
                + "\"allowedActions\":[\"files.manage\"]}";
    }

    static String mfa(String methods) {
        return "{\"ok\":true,\"mfaRequired\":true,\"mfaToken\":\"" + "M".repeat(43) + "\",\"expiresInSeconds\":300,\"methods\":" + methods + "}";
    }

    static Reply ok(String body) {
        return Reply.json(200, body);
    }

    static Reply withNonce(Reply reply, String nonce) {
        java.util.Map<String, String> headers = new java.util.HashMap<>(reply.headers());
        headers.put("DPoP-Nonce", nonce);
        return Reply.with(reply.status(), reply.body(), headers);
    }

    static Session sessionOf(String token) {
        return new Session(token, new ApiModels.UserInfo("u1", "bob", "Bob", false, ApiModels.Role.USER, false),
                java.time.Instant.parse("2100-01-01T00:00:00Z"), Duration.ofMinutes(15), java.util.List.of());
    }

    // ------------------------------------------------------------------ independent checks

    static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static boolean ed25519Verifies(byte[] publicKey, byte[] message, byte[] signature) {
        try {
            byte[] der = new byte[12 + 32];
            System.arraycopy(HexFormat.of().parseHex("302a300506032b6570032100"), 0, der, 0, 12);
            System.arraycopy(publicKey, 0, der, 12, 32);
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der)));
            verifier.update(message);
            return verifier.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    /** The transcript written out by hand from docs/CRYPTO.md section 3, not with the client's class. */
    static byte[] transcript(String label, String serverId, String username, byte[] challenge, byte[] publicKey, String thumbprint,
                             byte[] salt, int kdfVersion, int iterations, int memoryKib, int parallelism) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        field(out, label.getBytes(StandardCharsets.US_ASCII));
        field(out, ByteBuffer.allocate(4).putInt(1).array());
        field(out, "sig".getBytes(StandardCharsets.US_ASCII));
        field(out, serverId.getBytes(StandardCharsets.UTF_8));
        field(out, username.getBytes(StandardCharsets.UTF_8));
        field(out, challenge);
        field(out, publicKey);
        field(out, thumbprint.getBytes(StandardCharsets.US_ASCII));
        field(out, salt);
        for (int v : new int[]{kdfVersion, iterations, memoryKib, parallelism}) {
            field(out, ByteBuffer.allocate(4).putInt(v).array());
        }
        return out.toByteArray();
    }

    private static void field(ByteArrayOutputStream out, byte[] value) {
        out.writeBytes(ByteBuffer.allocate(4).putInt(value.length).array());
        out.writeBytes(value);
    }

    static byte[] unb64(String text) {
        return Base64.getUrlDecoder().decode(text);
    }

    static JsonNode json(String text) {
        return JSON.readTree(text);
    }

    /** A DPoP proof taken apart with plain Base64 and JSON, and its signature checked against the key inside it. */
    record Decoded(JsonNode header, JsonNode claims, boolean signatureOk, String thumbprint) {
    }

    static Decoded decodeProof(String proof) {
        String[] parts = proof.split("\\.");
        JsonNode header = json(new String(unb64(parts[0]), StandardCharsets.UTF_8));
        JsonNode claims = json(new String(unb64(parts[1]), StandardCharsets.UTF_8));
        byte[] key = unb64(header.path("jwk").path("x").asString());
        boolean ok = ed25519Verifies(key, (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII), unb64(parts[2]));
        String thumbprint = b64(sha256(("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + header.path("jwk").path("x").asString() + "\"}")
                .getBytes(StandardCharsets.UTF_8)));
        return new Decoded(header, claims, ok, thumbprint);
    }

    static Seen only(java.util.List<Seen> seen, String path) {
        return seen.stream().filter(s -> s.path().equals(path)).reduce((a, b) -> {
            throw new AssertionError("more than one request to " + path);
        }).orElseThrow(() -> new AssertionError("no request to " + path));
    }

    static long count(java.util.List<Seen> seen, String path) {
        return seen.stream().filter(s -> s.path().equals(path)).count();
    }
}
