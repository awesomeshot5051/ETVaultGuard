package net.englandtechnologies.crypto.vault;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HexFormat;
import java.util.Properties;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Stored samples of the slot and the file container, read from {@code format-vectors.properties}.
 * The encryption itself is randomized, so these are not "expected outputs"; they are real outputs of
 * format version 1 that every later version of the code must still open. If this test fails, the
 * on-disk format changed, and every existing user's vault would stop opening. Do not "fix" it by
 * regenerating the samples.
 *
 * <p>The same file is opened by {@code src/test/python/verify_vectors.py}, which uses a different
 * library and the format description only. That is what shows the primitives are used correctly, which
 * stored samples from the same code could never show on their own.</p>
 *
 * <p>The keys are obvious constants. They protect nothing real.</p>
 */
class FormatVectorTest {

    private static final Properties V = load();

    private static Properties load() {
        try (InputStream in = FormatVectorTest.class.getResourceAsStream("/format-vectors.properties")) {
            Properties p = new Properties();
            p.load(in);
            return p;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] hex(String key) {
        return HexFormat.of().parseHex(V.getProperty(key));
    }

    private static final UUID USER = UUID.fromString(V.getProperty("userId"));

    @Test
    void theStoredSlotStillOpens() {
        KeySlot slot = new KeySlot(UUID.fromString(V.getProperty("slotId")), SlotType.PASSWORD, 1, 0,
                Integer.parseInt(V.getProperty("slotVaultKeyVersion")), hex("slotWrappedHex"));
        try (VaultKey vk = KeyWrapper.unwrap(USER, hex("encKeyHex"), slot)) {
            assertArrayEquals(hex("vaultKeyHex"), vk.copyBytes());
        }
    }

    @Test
    void theStoredFileStillOpens() throws IOException {
        try (VaultKey vk = VaultKey.of(hex("vaultKeyHex"))) {
            ByteArrayOutputStream plain = new ByteArrayOutputStream();
            FileMetadata meta = FileCrypto.decrypt(USER, vk, new ByteArrayInputStream(hex("fileHex")), plain);
            assertEquals(V.getProperty("filePlaintext"), plain.toString());
            assertEquals(new FileMetadata(V.getProperty("fileName"), V.getProperty("filePath"),
                    Long.parseLong(V.getProperty("fileSize")), Long.parseLong(V.getProperty("fileModifiedMillis")),
                    V.getProperty("fileMime")), meta);
        }
    }

    @Test
    void theStoredIndexStillOpens() {
        try (VaultKey vk = VaultKey.of(hex("vaultKeyHex"))) {
            VaultIndex.Loaded loaded = VaultIndex.open(USER, vk, Integer.parseInt(V.getProperty("indexKeyVersion")), hex("indexHex"));
            assertEquals(Long.parseLong(V.getProperty("indexRevision")), loaded.revision());
            UUID a1 = UUID.fromString("00000000-0000-0000-0000-0000000000a1");
            assertEquals(java.util.List.of(
                    VaultEntry.folder(a1, VaultEntry.ROOT, "Docs", 1700000000000L),
                    VaultEntry.file(UUID.fromString("00000000-0000-0000-0000-0000000000a2"), a1, "a.txt",
                            UUID.fromString("00000000-0000-0000-0000-0000000000b2"), 26, 1700000000000L, "text/plain"),
                    VaultEntry.file(UUID.fromString("00000000-0000-0000-0000-0000000000a3"), VaultEntry.ROOT, "gone.txt",
                            UUID.fromString("00000000-0000-0000-0000-0000000000b3"), 1, 5, "").withTrashedAt(1700000001000L)),
                    loaded.entries());
        }
    }
}
