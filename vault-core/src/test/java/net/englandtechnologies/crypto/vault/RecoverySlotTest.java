package net.englandtechnologies.crypto.vault;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Properties;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The RECOVERY key slot: it opens only for its own key, user, type and labels, and the slots written by an independent
 * implementation open here (and the other way round, see {@code verify_recovery.py}).
 */
class RecoverySlotTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final Properties V = new Properties();

    static {
        try (InputStream in = RecoverySlotTest.class.getResourceAsStream("/recovery-vectors.properties")) {
            V.load(in);
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private static VaultException kindOf(Runnable action, VaultException.Kind expected) {
        VaultException e = assertThrows(VaultException.class, action::run);
        assertEquals(expected, e.kind());
        return e;
    }

    private static byte[] filled(int value) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }

    @Test
    void wrapAndUnwrapGivesTheSameVaultKey() {
        try (VaultKey vk = VaultKey.generate(); RecoveryKey rk = RecoveryKey.generate()) {
            KeySlot slot = KeyWrapper.wrapRecovery(USER, rk, vk, 3);
            assertEquals(SlotType.RECOVERY, slot.type());
            assertEquals(0, slot.kdfFlags());
            assertEquals(3, slot.vaultKeyVersion());
            assertEquals(KeyWrapper.WRAPPED_BYTES, slot.wrapped().length);
            try (VaultKey opened = KeyWrapper.unwrapRecovery(USER, rk, slot)) {
                assertArrayEquals(vk.copyBytes(), opened.copyBytes());
            }
        }
    }

    @Test
    void aWrongKeyAWrongUserAndAChangedLabelDoNotOpenIt() {
        try (VaultKey vk = VaultKey.generate(); RecoveryKey rk = RecoveryKey.generate(); RecoveryKey other = RecoveryKey.generate()) {
            KeySlot slot = KeyWrapper.wrapRecovery(USER, rk, vk, 1);
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, other, slot), VaultException.Kind.AUTHENTICATION_FAILED);
            kindOf(() -> KeyWrapper.unwrapRecovery(UUID.randomUUID(), rk, slot), VaultException.Kind.AUTHENTICATION_FAILED);
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, rk,
                    new KeySlot(slot.slotId(), slot.type(), slot.slotVersion(), slot.kdfFlags(), 2, slot.wrapped())),
                    VaultException.Kind.AUTHENTICATION_FAILED);
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, rk,
                    new KeySlot(UUID.randomUUID(), slot.type(), slot.slotVersion(), slot.kdfFlags(), 1, slot.wrapped())),
                    VaultException.Kind.AUTHENTICATION_FAILED);
            byte[] flipped = slot.wrapped();
            flipped[20] ^= 1;
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, rk, slot.withWrapped(flipped)), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void aSlotOfAnotherTypeVersionOrFlagIsNotOpenedAsRecovery() {
        try (VaultKey vk = VaultKey.generate(); RecoveryKey rk = RecoveryKey.generate()) {
            KeySlot slot = KeyWrapper.wrapRecovery(USER, rk, vk, 1);
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, rk,
                    new KeySlot(slot.slotId(), SlotType.PASSWORD, 1, 0, 1, slot.wrapped())), VaultException.Kind.UNSUPPORTED);
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, rk,
                    new KeySlot(slot.slotId(), SlotType.RECOVERY, 2, 0, 1, slot.wrapped())), VaultException.Kind.UNSUPPORTED);
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, rk,
                    new KeySlot(slot.slotId(), SlotType.RECOVERY, 1, 1, 1, slot.wrapped())), VaultException.Kind.UNSUPPORTED);
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, rk, slot.withWrapped(new byte[10])), VaultException.Kind.MALFORMED);
        }
    }

    @Test
    void aPasswordCannotOpenARecoverySlotAndARecoveryKeyCannotOpenAPasswordSlot() {
        try (VaultKey vk = VaultKey.generate(); RecoveryKey rk = RecoveryKey.of(filled(9))) {
            KeySlot recovery = KeyWrapper.wrapRecovery(USER, rk, vk, 1);
            kindOf(() -> KeyWrapper.unwrap(USER, filled(9), recovery), VaultException.Kind.UNSUPPORTED);
            KeySlot password = KeyWrapper.wrapPassword(USER, filled(9), vk, 1);
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, rk, password), VaultException.Kind.UNSUPPORTED);
            // even with the type label forced, the two key derivations are not the same key
            kindOf(() -> KeyWrapper.unwrapRecovery(USER, rk,
                    new KeySlot(password.slotId(), SlotType.RECOVERY, 1, 0, 1, password.wrapped())),
                    VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void theSlotTheIndependentImplementationWroteOpensHere() {
        byte[] expected = HexFormat.of().parseHex(V.getProperty("vaultKeyHex"));
        try (RecoveryKey rk = RecoveryKey.parse(V.getProperty("text"))) {
            KeySlot slot = new KeySlot(UUID.fromString(V.getProperty("slotId")), SlotType.RECOVERY, 1, 0,
                    Integer.parseInt(V.getProperty("vaultKeyVersion")), HexFormat.of().parseHex(V.getProperty("pySlotWrappedHex")));
            try (VaultKey vk = KeyWrapper.unwrapRecovery(UUID.fromString(V.getProperty("userId")), rk, slot)) {
                assertArrayEquals(expected, vk.copyBytes());
            }
        }
    }

    @Test
    void theSlotThisCodeWroteIsStoredSoThePythonScriptCanOpenIt() {
        assertNotNull(V.getProperty("javaSlotWrappedHex"), "run the generator once and store the Java-made slot");
        byte[] expected = HexFormat.of().parseHex(V.getProperty("vaultKeyHex"));
        try (RecoveryKey rk = RecoveryKey.parse(V.getProperty("text"))) {
            KeySlot slot = new KeySlot(UUID.fromString(V.getProperty("javaSlotId")), SlotType.RECOVERY, 1, 0,
                    Integer.parseInt(V.getProperty("vaultKeyVersion")), HexFormat.of().parseHex(V.getProperty("javaSlotWrappedHex")));
            try (VaultKey vk = KeyWrapper.unwrapRecovery(UUID.fromString(V.getProperty("userId")), rk, slot)) {
                assertArrayEquals(expected, vk.copyBytes());
                assertTrue(slot.wrapped().length == KeyWrapper.WRAPPED_BYTES);
            }
        }
    }
}
