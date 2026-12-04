package net.englandtechnologies.crypto;

import java.util.Arrays;
import java.util.Base64;

/**
 * The two keys derived from a password. Call {@link #close()} as soon as they are no longer needed.
 *
 * <p>{@code authKey} is sent to the server (as {@link #authKeyText()}). {@code encKey} never leaves
 * the client and is reserved for later encryption work.</p>
 */
public final class DerivedKeys implements AutoCloseable {

    private final byte[] authKey;
    private final byte[] encKey;

    DerivedKeys(byte[] authKey, byte[] encKey) {
        this.authKey = authKey;
        this.encKey = encKey;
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
     * Overwrites both keys with zeros.
     */
    @Override
    public void close() {
        Arrays.fill(authKey, (byte) 0);
        Arrays.fill(encKey, (byte) 0);
    }

    @Override
    public String toString() {
        return "DerivedKeys[redacted]";
    }
}
