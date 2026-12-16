package net.englandtechnologies.crypto.vault;

import com.google.crypto.tink.subtle.AesGcmJce;
import com.google.crypto.tink.subtle.Hkdf;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;

/**
 * Wraps and unwraps the vault key in key slots.
 *
 * <ol>
 * <li>The slot KEK is {@code HKDF-SHA256(encKey, info "etvg-kek-password-v1")} for a password slot and
 * {@code HKDF-SHA256(recoveryKey, info "etvg-kek-recovery-v1")} for a recovery slot (the key has 256 random bits, so there is no
 * Argon2 step).</li>
 * <li>The vault key is encrypted with AES-256-GCM under the KEK. The output is
 * {@code nonce(12) || ciphertext(32) || tag(16)}, 60 bytes.</li>
 * <li>The associated data binds the user id, slot id, slot type, slot version, flags and vault key
 * version (see {@link #slotAad}).</li>
 * </ol>
 *
 * <p>Every method that takes an {@code encKey} leaves it untouched. The caller wipes it. Every
 * intermediate key made here is wiped.</p>
 */
public final class KeyWrapper {

    public static final int CURRENT_SLOT_VERSION = 1;
    public static final int WRAPPED_BYTES = 12 + VaultKey.BYTES + 16;

    private static final byte[] KEK_INFO_PASSWORD = "etvg-kek-password-v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] KEK_INFO_RECOVERY = "etvg-kek-recovery-v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] NO_SALT = new byte[0];

    private KeyWrapper() {
    }

    /**
     * Wraps the vault key into a new PASSWORD slot.
     *
     * @param userId          the account's id (the server's user id)
     * @param encKey          the 32 byte {@code encKey} from {@link net.englandtechnologies.crypto.DerivedKeys}
     * @param vaultKey        the vault key to protect
     * @param vaultKeyVersion the generation of the vault key (1 for a new vault)
     * @return the slot, ready to send to the server
     */
    public static KeySlot wrapPassword(UUID userId, byte[] encKey, VaultKey vaultKey, int vaultKeyVersion) {
        UUID slotId = UUID.randomUUID();
        byte[] kek = passwordKek(encKey);
        byte[] vk = vaultKey.copyBytes();
        try {
            byte[] aad = slotAad(userId, slotId, SlotType.PASSWORD, CURRENT_SLOT_VERSION, 0, vaultKeyVersion);
            byte[] wrapped = new AesGcmJce(kek).encrypt(vk, aad);
            return new KeySlot(slotId, SlotType.PASSWORD, CURRENT_SLOT_VERSION, 0, vaultKeyVersion, wrapped);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Wrapping the vault key failed.", e);
        } finally {
            Arrays.fill(kek, (byte) 0);
            Arrays.fill(vk, (byte) 0);
        }
    }

    /**
     * Opens a slot.
     *
     * @throws VaultException UNSUPPORTED for a slot type, version or flag this client cannot open;
     *                        MALFORMED for a wrapped value of the wrong size; AUTHENTICATION_FAILED for a wrong
     *                        password or a slot that was changed
     */
    public static VaultKey unwrap(UUID userId, byte[] encKey, KeySlot slot) {
        if (slot.slotVersion() != CURRENT_SLOT_VERSION) {
            throw new VaultException(VaultException.Kind.UNSUPPORTED,
                    "This key slot uses version " + slot.slotVersion() + ". A newer version of the program is needed.");
        }
        if (slot.type() != SlotType.PASSWORD) {
            throw new VaultException(VaultException.Kind.UNSUPPORTED,
                    "This key slot of type " + slot.type() + " cannot be opened with a password.");
        }
        if (slot.kdfFlags() != 0) {
            throw new VaultException(VaultException.Kind.UNSUPPORTED,
                    "This key slot needs a feature this version does not have. A newer version of the program is needed.");
        }
        byte[] wrapped = slot.wrapped();
        if (wrapped.length != WRAPPED_BYTES) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The key slot has the wrong size.");
        }
        byte[] kek = passwordKek(encKey);
        byte[] vk = null;
        try {
            byte[] aad = slotAad(userId, slot.slotId(), slot.type(), slot.slotVersion(), slot.kdfFlags(), slot.vaultKeyVersion());
            vk = new AesGcmJce(kek).decrypt(wrapped, aad);
            return VaultKey.of(vk);
        } catch (GeneralSecurityException e) {
            throw new VaultException(VaultException.Kind.AUTHENTICATION_FAILED,
                    "The vault key could not be opened. The password is wrong or the key slot was changed.", e);
        } finally {
            Arrays.fill(kek, (byte) 0);
            if (vk != null) {
                Arrays.fill(vk, (byte) 0);
            }
        }
    }

    /**
     * Wraps the vault key into a new RECOVERY slot. The slot is opened once before it is returned, so one that could not be
     * opened never reaches the server.
     */
    public static KeySlot wrapRecovery(UUID userId, RecoveryKey recoveryKey, VaultKey vaultKey, int vaultKeyVersion) {
        UUID slotId = UUID.randomUUID();
        byte[] rk = recoveryKey.copyBytes();
        byte[] kek = recoveryKek(rk);
        byte[] vk = vaultKey.copyBytes();
        try {
            byte[] aad = slotAad(userId, slotId, SlotType.RECOVERY, CURRENT_SLOT_VERSION, 0, vaultKeyVersion);
            KeySlot slot = new KeySlot(slotId, SlotType.RECOVERY, CURRENT_SLOT_VERSION, 0, vaultKeyVersion,
                    new AesGcmJce(kek).encrypt(vk, aad));
            unwrapRecovery(userId, recoveryKey, slot).close();
            return slot;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Wrapping the vault key failed.", e);
        } finally {
            Arrays.fill(rk, (byte) 0);
            Arrays.fill(kek, (byte) 0);
            Arrays.fill(vk, (byte) 0);
        }
    }

    /**
     * Opens a RECOVERY slot.
     *
     * @throws VaultException UNSUPPORTED for another slot type, version or flag; MALFORMED for a wrapped value of the wrong size;
     *                        AUTHENTICATION_FAILED for a wrong key or a slot that was changed
     */
    public static VaultKey unwrapRecovery(UUID userId, RecoveryKey recoveryKey, KeySlot slot) {
        if (slot.slotVersion() != CURRENT_SLOT_VERSION) {
            throw new VaultException(VaultException.Kind.UNSUPPORTED,
                    "This key slot uses version " + slot.slotVersion() + ". A newer version of the program is needed.");
        }
        if (slot.type() != SlotType.RECOVERY) {
            throw new VaultException(VaultException.Kind.UNSUPPORTED,
                    "This key slot of type " + slot.type() + " cannot be opened with a recovery key.");
        }
        if (slot.kdfFlags() != 0) {
            throw new VaultException(VaultException.Kind.UNSUPPORTED,
                    "This key slot needs a feature this version does not have. A newer version of the program is needed.");
        }
        byte[] wrapped = slot.wrapped();
        if (wrapped.length != WRAPPED_BYTES) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The key slot has the wrong size.");
        }
        byte[] rk = recoveryKey.copyBytes();
        byte[] kek = recoveryKek(rk);
        byte[] vk = null;
        try {
            byte[] aad = slotAad(userId, slot.slotId(), slot.type(), slot.slotVersion(), slot.kdfFlags(), slot.vaultKeyVersion());
            vk = new AesGcmJce(kek).decrypt(wrapped, aad);
            return VaultKey.of(vk);
        } catch (GeneralSecurityException e) {
            throw new VaultException(VaultException.Kind.AUTHENTICATION_FAILED,
                    "The vault key could not be opened. The recovery key is wrong or the key slot was changed.", e);
        } finally {
            Arrays.fill(rk, (byte) 0);
            Arrays.fill(kek, (byte) 0);
            if (vk != null) {
                Arrays.fill(vk, (byte) 0);
            }
        }
    }

    private static byte[] recoveryKek(byte[] recoveryKey) {
        if (recoveryKey == null || recoveryKey.length != RecoveryKey.BYTES) {
            throw new IllegalArgumentException("A recovery key is 32 bytes.");
        }
        try {
            return Hkdf.computeHkdf("HmacSha256", recoveryKey, NO_SALT, KEK_INFO_RECOVERY, 32);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Key derivation failed.", e);
        }
    }

    /**
     * Moves the vault key from the old password's slot to a new one for the new password, which is what a
     * password change needs. The same vault key is kept, so no file has to be touched. The new slot is opened
     * again before it is returned, so a broken re-wrap is caught here and never reaches the server.
     *
     * @param oldEncKey {@code encKey} of the current password
     * @param newEncKey {@code encKey} of the new password
     * @return the replacement slot (new slot id, same vault key version)
     */
    public static KeySlot rewrap(UUID userId, byte[] oldEncKey, byte[] newEncKey, KeySlot current) {
        try (VaultKey vk = unwrap(userId, oldEncKey, current)) {
            KeySlot next = wrapPassword(userId, newEncKey, vk, current.vaultKeyVersion());
            try (VaultKey check = unwrap(userId, newEncKey, next)) {
                byte[] a = check.copyBytes();
                byte[] b = vk.copyBytes();
                try {
                    if (!java.security.MessageDigest.isEqual(a, b)) {
                        throw new IllegalStateException("The re-wrapped slot does not hold the same vault key.");
                    }
                } finally {
                    Arrays.fill(a, (byte) 0);
                    Arrays.fill(b, (byte) 0);
                }
            }
            return next;
        }
    }

    /**
     * @return the associated data for a slot, see the class description
     */
    static byte[] slotAad(UUID userId, UUID slotId, SlotType type, int slotVersion, int kdfFlags, int vaultKeyVersion) {
        return Aad.build("etvg-slot-v1", Aad.uuid(userId), Aad.uuid(slotId), Aad.integer(type.code()),
                Aad.integer(slotVersion), Aad.integer(kdfFlags), Aad.integer(vaultKeyVersion));
    }

    private static byte[] passwordKek(byte[] encKey) {
        if (encKey == null || encKey.length != 32) {
            throw new IllegalArgumentException("encKey must be 32 bytes.");
        }
        try {
            return Hkdf.computeHkdf("HmacSha256", encKey, NO_SALT, KEK_INFO_PASSWORD, 32);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Key derivation failed.", e);
        }
    }
}
