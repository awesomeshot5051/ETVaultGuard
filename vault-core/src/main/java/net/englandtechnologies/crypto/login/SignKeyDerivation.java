package net.englandtechnologies.crypto.login;

import com.google.crypto.tink.subtle.Hkdf;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/**
 * The seed of the v2 login signing key: {@code HKDF-SHA256(master, empty salt, info "etvg-sign-v2", 32)}
 * (docs/LOGIN_V2_PLAN.md, section 4.1). {@code master} is the Argon2id output that {@code authKey} and {@code encKey}
 * also come from; a different info string makes the three outputs independent.
 */
public final class SignKeyDerivation {

    public static final String INFO = "etvg-sign-v2";
    public static final int SEED_BYTES = 32;
    private static final byte[] INFO_BYTES = INFO.getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_SALT = new byte[0];

    private SignKeyDerivation() {
    }

    /**
     * @param master the 32 byte Argon2id output. Not modified, not kept.
     * @return the 32 byte seed. The caller must wipe it.
     */
    public static byte[] seedFromMaster(byte[] master) {
        try {
            return Hkdf.computeHkdf("HmacSha256", master, NO_SALT, INFO_BYTES, SEED_BYTES);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Key derivation failed.", e);
        }
    }
}
