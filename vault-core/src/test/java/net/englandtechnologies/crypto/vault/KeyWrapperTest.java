package net.englandtechnologies.crypto.vault;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.KdfParameters;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Key slots: a slot opens only for the right password, user and labels, and refuses anything this
 * version does not understand. Keys here are made at run time or are obvious test constants.
 */
class KeyWrapperTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final KdfParameters CHEAP = new KdfParameters(1, 8192, 1);

    private static byte[] filled(int value) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }

    private static VaultException kindOf(Runnable action, VaultException.Kind expected) {
        VaultException e = assertThrows(VaultException.class, action::run);
        assertEquals(expected, e.kind());
        return e;
    }

    @Test
    void wrapAndUnwrapGivesTheSameVaultKey() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot slot = KeyWrapper.wrapPassword(USER, filled(7), vk, 1);
            assertEquals(KeyWrapper.WRAPPED_BYTES, slot.wrapped().length);
            assertEquals(SlotType.PASSWORD, slot.type());
            assertEquals(0, slot.kdfFlags());
            try (VaultKey opened = KeyWrapper.unwrap(USER, filled(7), slot)) {
                assertArrayEquals(vk.copyBytes(), opened.copyBytes());
            }
        }
    }

    @Test
    void wrappingTwiceGivesDifferentBytes() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot a = KeyWrapper.wrapPassword(USER, filled(7), vk, 1);
            KeySlot b = KeyWrapper.wrapPassword(USER, filled(7), vk, 1);
            assertNotEquals(a.slotId(), b.slotId());
            assertTrue(!Arrays.equals(a.wrapped(), b.wrapped()));
        }
    }

    @Test
    void wrongEncKeyFails() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot slot = KeyWrapper.wrapPassword(USER, filled(7), vk, 1);
            kindOf(() -> KeyWrapper.unwrap(USER, filled(8), slot), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void aSlotMovedToAnotherUserFails() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot slot = KeyWrapper.wrapPassword(USER, filled(7), vk, 1);
            UUID other = UUID.fromString("99999999-2222-3333-4444-555555555555");
            kindOf(() -> KeyWrapper.unwrap(other, filled(7), slot), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void changingAnyBoundFieldFails() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot s = KeyWrapper.wrapPassword(USER, filled(7), vk, 1);
            byte[] w = s.wrapped();
            // key version
            kindOf(() -> KeyWrapper.unwrap(USER, filled(7),
                    new KeySlot(s.slotId(), s.type(), s.slotVersion(), s.kdfFlags(), 2, w)), VaultException.Kind.AUTHENTICATION_FAILED);
            // slot id
            kindOf(() -> KeyWrapper.unwrap(USER, filled(7),
                    new KeySlot(UUID.randomUUID(), s.type(), s.slotVersion(), s.kdfFlags(), 1, w)), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void everyFlippedBitOfTheWrappedKeyFails() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot s = KeyWrapper.wrapPassword(USER, filled(7), vk, 1);
            for (int i = 0; i < KeyWrapper.WRAPPED_BYTES; i++) {
                byte[] w = s.wrapped();
                w[i] ^= 0x01;
                KeySlot bad = s.withWrapped(w);
                kindOf(() -> KeyWrapper.unwrap(USER, filled(7), bad), VaultException.Kind.AUTHENTICATION_FAILED);
            }
        }
    }

    @Test
    void wrongSizeIsMalformed() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot s = KeyWrapper.wrapPassword(USER, filled(7), vk, 1);
            kindOf(() -> KeyWrapper.unwrap(USER, filled(7), s.withWrapped(new byte[10])), VaultException.Kind.MALFORMED);
        }
    }

    @Test
    void unknownVersionTypeAndFlagsAreRefusedNotGuessed() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot s = KeyWrapper.wrapPassword(USER, filled(7), vk, 1);
            byte[] w = s.wrapped();
            kindOf(() -> KeyWrapper.unwrap(USER, filled(7),
                    new KeySlot(s.slotId(), s.type(), 2, 0, 1, w)), VaultException.Kind.UNSUPPORTED);
            kindOf(() -> KeyWrapper.unwrap(USER, filled(7),
                    new KeySlot(s.slotId(), SlotType.RECOVERY, 1, 0, 1, w)), VaultException.Kind.UNSUPPORTED);
            kindOf(() -> KeyWrapper.unwrap(USER, filled(7),
                    new KeySlot(s.slotId(), SlotType.DEVICE, 1, 0, 1, w)), VaultException.Kind.UNSUPPORTED);
            kindOf(() -> KeyWrapper.unwrap(USER, filled(7),
                    new KeySlot(s.slotId(), s.type(), 1, KeySlot.FLAG_DEVICE_SECRET, 1, w)), VaultException.Kind.UNSUPPORTED);
            kindOf(() -> SlotType.fromCode(99), VaultException.Kind.UNSUPPORTED);
        }
    }

    @Test
    void rewrapKeepsTheVaultKeyAndTheOldPasswordNoLongerOpensTheNewSlot() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot old = KeyWrapper.wrapPassword(USER, filled(1), vk, 3);
            KeySlot next = KeyWrapper.rewrap(USER, filled(1), filled(2), old);
            assertEquals(3, next.vaultKeyVersion());
            assertNotEquals(old.slotId(), next.slotId());
            try (VaultKey opened = KeyWrapper.unwrap(USER, filled(2), next)) {
                assertArrayEquals(vk.copyBytes(), opened.copyBytes());
            }
            kindOf(() -> KeyWrapper.unwrap(USER, filled(1), next), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void rewrapWithTheWrongOldPasswordFailsAndProducesNothing() {
        try (VaultKey vk = VaultKey.generate()) {
            KeySlot old = KeyWrapper.wrapPassword(USER, filled(1), vk, 1);
            kindOf(() -> KeyWrapper.rewrap(USER, filled(9), filled(2), old), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void worksWithRealDerivedKeysAcrossAPasswordChange() {
        byte[] saltOld = new byte[16];
        byte[] saltNew = new byte[16];
        saltNew[0] = 1;
        try (VaultKey vk = VaultKey.generate();
             DerivedKeys before = ClientKeyDerivation.derive("old password 1".toCharArray(), saltOld, CHEAP);
             DerivedKeys after = ClientKeyDerivation.derive("new password 2".toCharArray(), saltNew, CHEAP)) {
            byte[] oldEnc = before.encKeyCopy();
            byte[] newEnc = after.encKeyCopy();
            KeySlot old = KeyWrapper.wrapPassword(USER, oldEnc, vk, 1);
            KeySlot next = KeyWrapper.rewrap(USER, oldEnc, newEnc, old);
            try (VaultKey opened = KeyWrapper.unwrap(USER, newEnc, next)) {
                assertArrayEquals(vk.copyBytes(), opened.copyBytes());
            }
            Arrays.fill(oldEnc, (byte) 0);
            Arrays.fill(newEnc, (byte) 0);
        }
    }

    @Test
    void vaultKeyIsWipedOnCloseAndRefusesUse() {
        VaultKey vk = VaultKey.generate();
        vk.close();
        assertTrue(vk.isClosed());
        assertThrows(IllegalStateException.class, vk::copyBytes);
        assertEquals("VaultKey[redacted]", vk.toString());
    }

    @Test
    void badEncKeyLengthIsRefused() {
        try (VaultKey vk = VaultKey.generate()) {
            assertThrows(IllegalArgumentException.class, () -> KeyWrapper.wrapPassword(USER, new byte[5], vk, 1));
        }
    }
}
