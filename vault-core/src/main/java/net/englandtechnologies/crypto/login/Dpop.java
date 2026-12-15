package net.englandtechnologies.crypto.login;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/** Small helpers shared by the DPoP proof builder and the key classes: the RFC 7638 thumbprint and the two digest spellings. */
public final class Dpop {

    private Dpop() {
    }

    /**
     * The RFC 7638 thumbprint of an Ed25519 key: SHA-256 of {@code {"crv":"Ed25519","kty":"OKP","x":"..."}} (members in
     * alphabetical order, no spaces), base64url without padding.
     */
    public static String thumbprint(byte[] publicKey) {
        String x = base64Url(publicKey);
        String canonical = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + x + "\"}";
        return base64Url(sha256(canonical.getBytes(StandardCharsets.UTF_8)));
    }

    public static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** The {@code ath} and {@code cdg} spelling: base64url of the SHA-256, 43 characters. */
    public static String digestClaim(byte[] bytes) {
        return base64Url(sha256(bytes));
    }

    /** The RFC 9530 {@code Content-Digest} header value: {@code sha-256=:<standard base64>:}. */
    public static String contentDigestHeader(byte[] body) {
        return "sha-256=:" + Base64.getEncoder().encodeToString(sha256(body)) + ":";
    }

    static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
