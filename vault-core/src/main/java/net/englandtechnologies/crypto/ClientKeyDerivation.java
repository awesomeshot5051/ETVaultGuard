package net.englandtechnologies.crypto;

import com.google.crypto.tink.subtle.Hkdf;
import de.mkammerer.argon2.Argon2Advanced;
import de.mkammerer.argon2.Argon2Factory;

import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.Base64;

/**
 * Client side key derivation for login option (b). It must match the server exactly
 * (see docs/API.md, section 3.1):
 *
 * <ol>
 * <li>password: NFKC normalized, UTF-8 bytes</li>
 * <li>master: Argon2id v0x13, 16 byte salt, server supplied cost, 32 bytes</li>
 * <li>authKey: HKDF-SHA256 over master, empty salt, info {@code etvg-auth-v1}, 32 bytes</li>
 * <li>encKey: the same with info {@code etvg-enc-v1}. Never sent anywhere.</li>
 * <li>signSeed: the same with info {@code etvg-sign-v2}, the seed of the v2 login key. Never sent anywhere.</li>
 * </ol>
 *
 * <p>Java strings cannot be wiped. Normalization creates one temporary String copy of the password
 * that is left to the garbage collector. Every byte array created here is wiped.</p>
 */
public final class ClientKeyDerivation {

    public static final int SALT_BYTES = 16;
    private static final int KEY_BYTES = 32;
    private static final byte[] AUTH_INFO = "etvg-auth-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ENC_INFO = "etvg-enc-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_SALT = new byte[0];

    private ClientKeyDerivation() {
    }

    /**
     * Derives the auth and encryption keys. This is slow on purpose (tens to hundreds of
     * milliseconds), so do not call it on a UI thread. The password array is not modified.
     *
     * @param password the password
     * @param salt     exactly 16 bytes from prelogin
     * @param params   validated cost parameters from prelogin
     * @return the derived keys; the caller must close them
     * @throws IllegalArgumentException if the salt is not 16 bytes
     * @throws IllegalStateException    if a primitive fails
     */
    public static DerivedKeys derive(char[] password, byte[] salt, KdfParameters params) {
        if (salt == null || salt.length != SALT_BYTES) {
            throw new IllegalArgumentException("Salt must be 16 bytes.");
        }
        byte[] pw = null;
        byte[] master = null;
        try {
            pw = normalizedUtf8(password);
            Argon2Advanced argon2 = Argon2Factory.createAdvanced(Argon2Factory.Argon2Types.ARGON2id);
            master = argon2.rawHash(params.iterations(), params.memoryKiB(), params.parallelism(), pw, salt);
            byte[] authKey = Hkdf.computeHkdf("HmacSha256", master, NO_SALT, AUTH_INFO, KEY_BYTES);
            byte[] encKey = Hkdf.computeHkdf("HmacSha256", master, NO_SALT, ENC_INFO, KEY_BYTES);
            byte[] signSeed = net.englandtechnologies.crypto.login.SignKeyDerivation.seedFromMaster(master);
            return new DerivedKeys(authKey, encKey, signSeed);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Key derivation failed.", e);
        } finally {
            if (pw != null) {
                Arrays.fill(pw, (byte) 0);
            }
            if (master != null) {
                Arrays.fill(master, (byte) 0);
            }
        }
    }

    private static byte[] normalizedUtf8(char[] password) {
        String normalized = Normalizer.normalize(CharBuffer.wrap(password), Normalizer.Form.NFKC);
        return normalized.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Checks the implementation against two of the three published test vectors (the cheap ones,
     * 8 MiB of memory), so a broken or mismatched crypto library is caught at startup instead of
     * showing up as "Invalid username or password" for everybody.
     *
     * @return true if both vectors match
     */
    public static boolean selfCheck() {
        byte[] salt = new byte[SALT_BYTES];
        for (int i = 0; i < salt.length; i++) {
            salt[i] = (byte) i;
        }
        KdfParameters cheap = new KdfParameters(1, 8192, 1);
        return vectorMatches("correct horse battery staple", salt, cheap, "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8")
                && vectorMatches("Ünïcödé Pässwörd ①", salt, cheap, "c7bi9Cpm21y_tbC54JQ-BPCxtxWfvFmguPGI28Zpmjo");
    }

    private static boolean vectorMatches(String password, byte[] salt, KdfParameters params, String expected) {
        char[] pw = password.toCharArray();
        try (DerivedKeys keys = derive(pw, salt, params)) {
            return keys.authKeyText().equals(expected);
        } catch (RuntimeException e) {
            return false;
        } finally {
            Arrays.fill(pw, '\0');
        }
    }

    /**
     * Decodes a base64url value without padding.
     *
     * @param text the encoded text
     * @return the bytes
     * @throws IllegalArgumentException if the text is not valid base64url
     */
    public static byte[] decodeBase64Url(String text) {
        return Base64.getUrlDecoder().decode(text);
    }
}
