package net.englandtechnologies.crypto.login;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Objects;

/**
 * Builds the DPoP proof (RFC 9449) the server's {@code DpopProofParser} accepts, and nothing else.
 *
 * <p>Header: exactly {@code typ} {@code dpop+jwt}, {@code alg} {@code EdDSA}, {@code jwk} with exactly {@code kty}
 * {@code OKP}, {@code crv} {@code Ed25519} and {@code x}. Claims: {@code jti} (16 random bytes, base64url, new for every
 * proof), {@code htm}, {@code htu}, {@code iat}, then {@code nonce}, {@code ath} and {@code cdg} when they apply. The
 * JSON is written by hand with fixed member names, so no input can add a member.</p>
 *
 * <p>{@code htu} is the configured origin plus the exact raw path that is sent, without query or fragment. A path that would
 * need percent-encoding is refused here (see {@link #requireSimplePath}), because the server compares {@code htu} with the
 * raw request path and the two could then differ. {@code cdg} and the {@code Content-Digest} header are computed from the
 * same byte array the caller sends. A request with no body (or an empty one) gets neither.</p>
 *
 * <p>The proof, the signature and the token never appear in a message or a log line here.</p>
 */
public final class DpopProofBuilder {

    private static final String HEADER_PREFIX = "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"";
    private static final int MAX_PROOF_CHARS = 1024;

    private final SigningKey key;
    private final Clock clock;
    private final SecureRandom random;
    private final String header;

    public DpopProofBuilder(SigningKey key) {
        this(key, Clock.systemUTC(), new SecureRandom());
    }

    public DpopProofBuilder(SigningKey key, Clock clock, SecureRandom random) {
        this.key = Objects.requireNonNull(key, "key");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
        this.header = Dpop.base64Url((HEADER_PREFIX + Dpop.base64Url(key.publicKey()) + "\"}}").getBytes(StandardCharsets.US_ASCII));
    }

    /**
     * What to send with a request.
     *
     * @param proof         the value of the {@code DPoP} header
     * @param contentDigest the value of the {@code Content-Digest} header, or null when the request has no body
     */
    public record Built(String proof, String contentDigest) {
        @Override
        public String toString() {
            return "Built[redacted]";
        }
    }

    /**
     * @param method      the HTTP method, upper case
     * @param origin      the configured server origin, {@code scheme://host[:port]} exactly as the server's
     *                    {@code vault.security.public-origin} is written
     * @param rawPath     the path that is sent, starting with a slash, no query, no percent-encoding
     * @param nonce       the latest {@code DPoP-Nonce} the server sent, or null if none yet
     * @param accessToken the session token (or MFA or passkey token) the request carries, or null when it carries none
     * @param body        the exact bytes that are sent as the body, or null or empty for none
     * @throws IllegalArgumentException if a value could not produce a proof the server accepts
     */
    public Built build(String method, String origin, String rawPath, String nonce, String accessToken, byte[] body) {
        requireMethod(method);
        requireOrigin(origin);
        requireSimplePath(rawPath);
        String htu = origin + rawPath;
        long iat = clock.instant().getEpochSecond();
        byte[] jtiBytes = new byte[16];
        random.nextBytes(jtiBytes);

        StringBuilder claims = new StringBuilder(256);
        claims.append("{\"jti\":\"").append(Dpop.base64Url(jtiBytes)).append("\",\"htm\":\"").append(method)
                .append("\",\"htu\":\"").append(htu).append("\",\"iat\":").append(iat);
        if (nonce != null) {
            requireBase64UrlText(nonce, 64);
            claims.append(",\"nonce\":\"").append(nonce).append('"');
        }
        if (accessToken != null) {
            claims.append(",\"ath\":\"").append(Dpop.digestClaim(accessToken.getBytes(StandardCharsets.US_ASCII))).append('"');
        }
        String contentDigest = null;
        if (body != null && body.length > 0) {
            claims.append(",\"cdg\":\"").append(Dpop.digestClaim(body)).append('"');
            contentDigest = Dpop.contentDigestHeader(body);
        }
        claims.append('}');

        String signingInput = header + "." + Dpop.base64Url(claims.toString().getBytes(StandardCharsets.UTF_8));
        String proof = signingInput + "." + Dpop.base64Url(key.sign(signingInput.getBytes(StandardCharsets.US_ASCII)));
        if (proof.length() > MAX_PROOF_CHARS) {
            throw new IllegalArgumentException("The proof would be longer than the server accepts.");
        }
        return new Built(proof, contentDigest);
    }

    /**
     * Refuses a path that needs percent-encoding or carries a query, fragment, dot segment or double slash. The server
     * compares {@code htu} with {@code public-origin} plus the raw request path, so what is signed must be what is sent.
     */
    public static void requireSimplePath(String rawPath) {
        Objects.requireNonNull(rawPath, "path");
        if (rawPath.length() < 1 || rawPath.charAt(0) != '/' || rawPath.length() > 200) {
            throw new IllegalArgumentException("The path must start with a slash.");
        }
        for (int i = 0; i < rawPath.length(); i++) {
            char c = rawPath.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '.' || c == '_' || c == '~' || c == '/';
            if (!ok) {
                throw new IllegalArgumentException("The path needs encoding or carries a query.");
            }
        }
        if (rawPath.contains("//") || rawPath.contains("/./") || rawPath.contains("/../") || rawPath.endsWith("/.")
                || rawPath.endsWith("/..")) {
            throw new IllegalArgumentException("The path is not in its simple form.");
        }
    }

    private static void requireMethod(String method) {
        Objects.requireNonNull(method, "method");
        if (method.length() < 3 || method.length() > 7 || !method.chars().allMatch(c -> c >= 'A' && c <= 'Z')) {
            throw new IllegalArgumentException("The method must be upper case letters.");
        }
    }

    private static final java.util.regex.Pattern ORIGIN = java.util.regex.Pattern.compile(
            "^https?://([A-Za-z0-9]([A-Za-z0-9.-]{0,98}[A-Za-z0-9])?|\\[[0-9A-Fa-f:.]{2,45}\\])(:[0-9]{1,5})?$");

    /** Only {@code scheme://host[:port]}: no path, query, fragment, user info, space, quote, backslash or non-ASCII. */
    private static void requireOrigin(String origin) {
        Objects.requireNonNull(origin, "origin");
        if (origin.length() > 120 || !ORIGIN.matcher(origin).matches()) {
            throw new IllegalArgumentException("The origin must be scheme://host[:port].");
        }
    }

    private static void requireBase64UrlText(String text, int max) {
        if (text.isEmpty() || text.length() > max) {
            throw new IllegalArgumentException("The nonce has the wrong length.");
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) {
                throw new IllegalArgumentException("The nonce is not base64url.");
            }
        }
    }
}
