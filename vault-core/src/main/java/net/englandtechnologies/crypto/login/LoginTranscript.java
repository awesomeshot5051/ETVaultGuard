package net.englandtechnologies.crypto.login;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * The exact bytes the client signs for the v2 login. It must equal the server's {@code LoginTranscript.encode()} byte for
 * byte (docs/CRYPTO.md section 3 encoding: the label first, then every field, each with a 4 byte big endian length). The
 * golden bytes in {@code login-v2-vectors.properties} are checked on both sides and by an independent Python script.
 *
 * <p>Fields after the label: protocol version (4 bytes), scheme ({@code sig}), server id, canonical username, challenge
 * (32), public key (32), install key thumbprint (43 characters, or empty when the session is not bound), KDF salt (16), then
 * KDF version, iterations, memory in KiB and parallelism as 4 bytes each.</p>
 *
 * <p>The server id is the string the server put in its answer. The caller must have compared it with the host of its own
 * configured server address before signing (LoginService does); this class only encodes.</p>
 */
public final class LoginTranscript {

    /** Which proof a transcript is for. The label keeps the purposes apart. */
    public enum Purpose {
        LOGIN("etvg-login-v2"),
        REAUTH("etvg-reauth-v2"),
        REGISTER("etvg-register-v2");

        private final String label;

        Purpose(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** The Argon2id settings that were used, with the server's parameter set version. */
    public record Kdf(int version, int iterations, int memoryKib, int parallelism) {
    }

    public static final int PROTOCOL_VERSION = 1;
    public static final String SCHEME_SIG = "sig";
    public static final int CHALLENGE_BYTES = 32;
    public static final int PUBLIC_KEY_BYTES = 32;
    public static final int SALT_BYTES = 16;
    public static final int THUMBPRINT_CHARS = 43;
    public static final int MAX_SERVER_ID_BYTES = 255;
    private static final int MAX_USERNAME_BYTES = 64 * 4;

    private LoginTranscript() {
    }

    /**
     * @param installThumbprint the thumbprint of the key the session is bound to, or the empty string
     * @throws IllegalArgumentException if a field has the wrong size or shape (the server would refuse it too)
     */
    public static byte[] encode(Purpose purpose, int protocolVersion, String scheme, String serverId, String username,
                                byte[] challenge, byte[] publicKey, String installThumbprint, byte[] kdfSalt, Kdf kdf) {
        Objects.requireNonNull(purpose, "purpose");
        Objects.requireNonNull(kdf, "kdf");
        requireText(scheme, 1, 16, "scheme");
        requireText(serverId, 1, MAX_SERVER_ID_BYTES, "server id");
        Objects.requireNonNull(username, "username");
        if (username.isEmpty() || username.getBytes(StandardCharsets.UTF_8).length > MAX_USERNAME_BYTES) {
            throw new IllegalArgumentException("username has the wrong length");
        }
        requireLength(challenge, CHALLENGE_BYTES, "challenge");
        requireLength(publicKey, PUBLIC_KEY_BYTES, "public key");
        requireLength(kdfSalt, SALT_BYTES, "kdf salt");
        Objects.requireNonNull(installThumbprint, "install thumbprint");
        if (!installThumbprint.isEmpty() && !isThumbprint(installThumbprint)) {
            throw new IllegalArgumentException("install thumbprint is neither empty nor 43 base64url characters");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(256);
        field(out, purpose.label.getBytes(StandardCharsets.US_ASCII));
        field(out, integer(protocolVersion));
        field(out, scheme.getBytes(StandardCharsets.US_ASCII));
        field(out, serverId.getBytes(StandardCharsets.UTF_8));
        field(out, username.getBytes(StandardCharsets.UTF_8));
        field(out, challenge);
        field(out, publicKey);
        field(out, installThumbprint.getBytes(StandardCharsets.US_ASCII));
        field(out, kdfSalt);
        field(out, integer(kdf.version()));
        field(out, integer(kdf.iterations()));
        field(out, integer(kdf.memoryKib()));
        field(out, integer(kdf.parallelism()));
        return out.toByteArray();
    }

    private static void field(ByteArrayOutputStream out, byte[] value) {
        out.writeBytes(integer(value.length));
        out.writeBytes(value);
    }

    private static byte[] integer(int value) {
        return ByteBuffer.allocate(4).putInt(value).array();
    }

    private static void requireText(String value, int min, int maxBytes, String name) {
        Objects.requireNonNull(value, name);
        int length = value.getBytes(StandardCharsets.UTF_8).length;
        if (length < min || length > maxBytes) {
            throw new IllegalArgumentException(name + " has the wrong length");
        }
    }

    private static void requireLength(byte[] value, int length, String name) {
        Objects.requireNonNull(value, name);
        if (value.length != length) {
            throw new IllegalArgumentException(name + " must be " + length + " bytes");
        }
    }

    private static boolean isThumbprint(String value) {
        if (value.length() != THUMBPRINT_CHARS) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }
}
