package net.englandtechnologies.crypto.login;

import com.google.crypto.tink.subtle.Ed25519Sign;

import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * An Ed25519 key that signs. It is used for two things: the login key derived from the password
 * ({@link SignKeyDerivation}) and the install key of a computer ({@link InstallKeyStore}). Both use Tink's Ed25519, which
 * is deterministic (RFC 8032), so the same key and message always give the same signature.
 *
 * <p>The seed is copied in and wiped from the caller's array. {@link #close()} wipes the copy this object holds. The
 * toString never shows key material.</p>
 */
public final class SigningKey implements AutoCloseable {

    private final byte[] seed;
    private final byte[] publicKey;
    private final Ed25519Sign signer;

    private SigningKey(byte[] seed) {
        try {
            Ed25519Sign.KeyPair pair = Ed25519Sign.KeyPair.newKeyPairFromSeed(seed);
            this.seed = seed.clone();
            this.publicKey = pair.getPublicKey();
            this.signer = new Ed25519Sign(this.seed);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not build the signing key.", e);
        }
    }

    /**
     * @param seed exactly 32 bytes. The array is zeroed before this returns.
     */
    public static SigningKey fromSeed(byte[] seed) {
        if (seed == null || seed.length != SignKeyDerivation.SEED_BYTES) {
            throw new IllegalArgumentException("An Ed25519 seed is 32 bytes.");
        }
        try {
            return new SigningKey(seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    public byte[] publicKey() {
        return publicKey.clone();
    }

    /**
     * @return the RFC 7638 thumbprint of the public key, base64url, 43 characters
     */
    public String thumbprint() {
        return Dpop.thumbprint(publicKey);
    }

    public byte[] sign(byte[] message) {
        try {
            return signer.sign(message);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Signing failed.", e);
        }
    }

    /**
     * @return a copy of the seed, for storage. The caller must wipe it.
     */
    byte[] seedCopy() {
        return seed.clone();
    }

    @Override
    public void close() {
        Arrays.fill(seed, (byte) 0);
    }

    @Override
    public String toString() {
        return "SigningKey[redacted]";
    }
}
