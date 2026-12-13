package net.englandtechnologies.crypto.vault;

import java.util.Objects;
import java.util.UUID;

/**
 * One way of opening the vault key, in the style of a LUKS key slot. The server stores these
 * fields as they are. It cannot read the wrapped key.
 *
 * <p>Every field except {@code wrapped} is bound into the wrapping as associated data, so a slot
 * moved to another user, relabelled, or given different flags no longer opens.</p>
 *
 * @param slotId          random id of this slot
 * @param type            what opens it
 * @param slotVersion     version of the wrapping scheme (1)
 * @param kdfFlags        bit 0 means a device secret is mixed into the key that wraps this slot. No flag is
 *                        supported yet, so any non-zero value is refused when opening
 * @param vaultKeyVersion which generation of the vault key this slot holds
 * @param wrapped         nonce, ciphertext and tag of the vault key
 */
public record KeySlot(UUID slotId, SlotType type, int slotVersion, int kdfFlags, int vaultKeyVersion,
                      byte[] wrapped) {

    /** Bit 0 of {@code kdfFlags}: a device secret is part of the key derivation. Reserved. */
    public static final int FLAG_DEVICE_SECRET = 1;

    public KeySlot {
        Objects.requireNonNull(slotId, "slotId");
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(wrapped, "wrapped");
        wrapped = wrapped.clone();
    }

    @Override
    public byte[] wrapped() {
        return wrapped.clone();
    }

    /**
     * @return a copy of this slot with different wrapped bytes (used by tests and by re-wrapping)
     */
    public KeySlot withWrapped(byte[] newWrapped) {
        return new KeySlot(slotId, type, slotVersion, kdfFlags, vaultKeyVersion, newWrapped);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof KeySlot s && slotId.equals(s.slotId) && type == s.type
                && slotVersion == s.slotVersion && kdfFlags == s.kdfFlags
                && vaultKeyVersion == s.vaultKeyVersion && java.util.Arrays.equals(wrapped, s.wrapped);
    }

    @Override
    public int hashCode() {
        return Objects.hash(slotId, type, slotVersion, kdfFlags, vaultKeyVersion) * 31 + java.util.Arrays.hashCode(wrapped);
    }

    @Override
    public String toString() {
        return "KeySlot[" + type + ", id=" + slotId + ", keyVersion=" + vaultKeyVersion + "]";
    }
}
