package net.englandtechnologies.crypto;

import java.util.Arrays;
import java.util.Base64;

/**
 * The two keys derived from a password. Call {@link #close()} as soon as they are no longer needed.
 *
 * <p>{@code authKey} is sent to the server (as {@link #authKeyText()}). {@code encKey} never leaves
 * the client and is reserved for later encryption work. {@code signSeed} is the seed of the v2 login signing key
 * and never leaves the client either.</p>
 */
public final class DerivedKeys implements AutoCloseable {

    private final byte[] authKey;
    private final byte[] encKey;
    private final byte[] signSeed;

    DerivedKeys(byte[] authKey, byte[] encKey, byte[] signSeed) {
        this.authKey = authKey;
        this.encKey = encKey;
        this.signSeed = signSeed;
    }

    /**
     * @return the auth key as base64url without padding (43 characters), the form the server expects
     */
    public String authKeyText() {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(authKey);
    }

    /**
     * @return a copy of the encryption key. The caller must wipe the copy.
     */
    public byte[] encKeyCopy() {
        return encKey.clone();
    }

    /**
     * @return a copy of the 32 byte seed of the login signing key (HKDF label {@code etvg-sign-v2}). It never leaves
     * the client. The caller must wipe the copy, for example by handing it to {@code SigningKey.fromSeed}, which does.
     */
    public byte[] signSeedCopy() {
        return signSeed.clone();
    }

    /**
     * Overwrites all keys with zeros.
     */
    @Override
    public void close() {
        Arrays.fill(authKey, (byte) 0);
        Arrays.fill(encKey, (byte) 0);
        Arrays.fill(signSeed, (byte) 0);
    }

    @Override
    public String toString() {
        return "DerivedKeys[redacted]";
    }
}
