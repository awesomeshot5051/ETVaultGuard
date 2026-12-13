package net.englandtechnologies.crypto.vault;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * The 32 byte vault key. It wraps every file's data key and never leaves the client in the clear.
 * Call {@link #close()} as soon as it is no longer needed (lock, logout, idle timeout).
 */
public final class VaultKey implements AutoCloseable {

    public static final int BYTES = 32;

    private final byte[] key;
    private boolean closed;

    private VaultKey(byte[] key) {
        this.key = key;
    }

    /**
     * @return a new random vault key
     */
    public static VaultKey generate() {
        byte[] bytes = new byte[BYTES];
        new SecureRandom().nextBytes(bytes);
        return new VaultKey(bytes);
    }

    /**
     * Takes a copy of the bytes. The caller still owns, and should wipe, its own array.
     *
     * @param bytes exactly 32 bytes
     * @return the key
     * @throws IllegalArgumentException if the length is wrong
     */
    public static VaultKey of(byte[] bytes) {
        if (bytes == null || bytes.length != BYTES) {
            throw new IllegalArgumentException("A vault key is 32 bytes.");
        }
        return new VaultKey(bytes.clone());
    }

    /**
     * @return a copy of the key bytes. The caller must wipe the copy.
     * @throws IllegalStateException if the key was closed
     */
    public byte[] copyBytes() {
        if (closed) {
            throw new IllegalStateException("The vault key is closed.");
        }
        return key.clone();
    }

    /**
     * @return true once {@link #close()} has run
     */
    public boolean isClosed() {
        return closed;
    }

    /**
     * Overwrites the key with zeros. Safe to call more than once.
     */
    @Override
    public void close() {
        closed = true;
        Arrays.fill(key, (byte) 0);
    }

    @Override
    public String toString() {
        return "VaultKey[redacted]";
    }
}
