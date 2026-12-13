package net.englandtechnologies.crypto.vault;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * File encryption: round trips at the sizes where streaming formats usually break, and every kind of
 * tampering the server (or anyone on the path) could attempt.
 */
class FileCryptoTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final FileMetadata META = new FileMetadata("report.pdf", "docs/2026", 123, 1_700_000_000_000L, "application/pdf");

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static byte[] container(VaultKey vk, byte[] plain) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        FileCrypto.encrypt(USER, vk, 1, META, new ByteArrayInputStream(plain), out);
        return out.toByteArray();
    }

    private static byte[] open(VaultKey vk, byte[] container) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        FileCrypto.decrypt(USER, vk, new ByteArrayInputStream(container), out);
        return out.toByteArray();
    }

    private static void assertRefused(VaultKey vk, byte[] container, VaultException.Kind kind) {
        VaultException e = assertThrows(VaultException.class, () -> open(vk, container));
        assertEquals(kind, e.kind());
    }

    private static int headerLength(byte[] container) throws IOException {
        return FileHeader.readFrom(new ByteArrayInputStream(container)).encode().length;
    }

    @Test
    void roundTripAtTheInterestingSizes() throws IOException {
        int seg = FileCrypto.SEGMENT_BYTES;
        int[] sizes = {0, 1, 15, 16, 17, 4096, seg - 41, seg - 40, seg - 39, seg, seg + 1, 2 * seg, 3 * seg + 17};
        try (VaultKey vk = VaultKey.generate()) {
            for (int size : sizes) {
                byte[] plain = random(size);
                assertArrayEquals(plain, open(vk, container(vk, plain)), "size " + size);
            }
        }
    }

    @Test
    void fiftyMebibyteRoundTrip() throws IOException {
        byte[] plain = random(50 * 1024 * 1024);
        try (VaultKey vk = VaultKey.generate()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(plain.length + 4096);
            FileCrypto.encrypt(USER, vk, 1, META, new ByteArrayInputStream(plain), out);
            ByteArrayOutputStream back = new ByteArrayOutputStream(plain.length);
            FileCrypto.decrypt(USER, vk, new ByteArrayInputStream(out.toByteArray()), back);
            assertArrayEquals(plain, back.toByteArray());
        }
    }

    @Test
    void metadataRoundTripsAndIsNotInTheClear() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] c = container(vk, random(100));
            FileHeader header = FileHeader.readFrom(new ByteArrayInputStream(c));
            assertEquals(META, FileCrypto.readMetadata(USER, vk, header));
            String text = new String(c, java.nio.charset.StandardCharsets.ISO_8859_1);
            assertFalse(text.contains("report.pdf"));
            assertFalse(text.contains("application/pdf"));
        }
    }

    @Test
    void splitHeaderAndBodyMatchTheContainer() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] plain = random(3000);
            ByteArrayOutputStream h = new ByteArrayOutputStream();
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            FileHeader header = FileCrypto.encrypt(USER, vk, 1, META, new ByteArrayInputStream(plain), h, b);
            assertArrayEquals(h.toByteArray(), header.encode());
            ByteArrayOutputStream back = new ByteArrayOutputStream();
            FileCrypto.decrypt(USER, vk, FileHeader.readFrom(new ByteArrayInputStream(h.toByteArray())),
                    new ByteArrayInputStream(b.toByteArray()), back);
            assertArrayEquals(plain, back.toByteArray());
        }
    }

    @Test
    void theSameFileEncryptsDifferentlyEachTime() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] plain = random(500);
            assertFalse(Arrays.equals(container(vk, plain), container(vk, plain)));
        }
    }

    @Test
    void wrongVaultKeyFails() throws IOException {
        try (VaultKey vk = VaultKey.generate(); VaultKey other = VaultKey.generate()) {
            assertRefused(other, container(vk, random(100)), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void anotherUsersIdFails() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] c = container(vk, random(100));
            UUID other = UUID.randomUUID();
            assertThrows(VaultException.class,
                    () -> FileCrypto.decrypt(other, vk, new ByteArrayInputStream(c), new ByteArrayOutputStream()));
        }
    }

    @Test
    void everyByteOfTheHeaderIsProtected() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] c = container(vk, random(200));
            int headerLength = headerLength(c);
            for (int i = 0; i < headerLength; i++) {
                byte[] bad = c.clone();
                bad[i] ^= 0x01;
                // Magic, version and length bytes are refused as malformed or unsupported; everything else must fail authentication.
                assertThrows(VaultException.class, () -> open(vk, bad), "header byte " + i);
            }
        }
    }

    @Test
    void aFlippedBitInAnySegmentFails() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] c = container(vk, random(3 * FileCrypto.SEGMENT_BYTES + 100));
            int body = headerLength(c);
            int[] offsets = {0, 20, 41, FileCrypto.SEGMENT_BYTES, 2 * FileCrypto.SEGMENT_BYTES + 5, c.length - body - 1};
            for (int offset : offsets) {
                byte[] bad = c.clone();
                bad[body + offset] ^= 0x01;
                assertRefused(vk, bad, VaultException.Kind.AUTHENTICATION_FAILED);
            }
        }
    }

    @Test
    void truncationFails() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] c = container(vk, random(3 * FileCrypto.SEGMENT_BYTES + 100));
            int body = headerLength(c);
            assertRefused(vk, Arrays.copyOf(c, c.length - 1), VaultException.Kind.AUTHENTICATION_FAILED);
            assertRefused(vk, Arrays.copyOf(c, c.length - 100), VaultException.Kind.AUTHENTICATION_FAILED);
            // Cut exactly on a segment boundary: the final segment is missing.
            assertRefused(vk, Arrays.copyOf(c, body + 2 * FileCrypto.SEGMENT_BYTES), VaultException.Kind.AUTHENTICATION_FAILED);
            assertRefused(vk, Arrays.copyOf(c, body + FileCrypto.SEGMENT_BYTES), VaultException.Kind.AUTHENTICATION_FAILED);
            assertRefused(vk, Arrays.copyOf(c, body), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void reorderedSegmentsFail() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] c = container(vk, random(3 * FileCrypto.SEGMENT_BYTES + 100));
            int body = headerLength(c);
            int seg = FileCrypto.SEGMENT_BYTES;
            byte[] bad = c.clone();
            System.arraycopy(c, body + seg, bad, body + 2 * seg, seg);
            System.arraycopy(c, body + 2 * seg, bad, body + seg, seg);
            assertRefused(vk, bad, VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void aBodyFromAnotherFileFails() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] a = container(vk, random(500));
            byte[] b = container(vk, random(500));
            int ha = headerLength(a);
            int hb = headerLength(b);
            byte[] swapped = new byte[ha + (b.length - hb)];
            System.arraycopy(a, 0, swapped, 0, ha);
            System.arraycopy(b, hb, swapped, ha, b.length - hb);
            assertRefused(vk, swapped, VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void aHeaderFromAnotherFileFails() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] a = container(vk, random(500));
            byte[] b = container(vk, random(500));
            int ha = headerLength(a);
            int hb = headerLength(b);
            byte[] swapped = new byte[hb + (a.length - ha)];
            System.arraycopy(b, 0, swapped, 0, hb);
            System.arraycopy(a, ha, swapped, hb, a.length - ha);
            assertRefused(vk, swapped, VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void notOurFileAndUnknownVersionAreRecognizedAsSuch() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            assertRefused(vk, "this is a text file, not a vault file".getBytes(), VaultException.Kind.MALFORMED);
            assertRefused(vk, new byte[0], VaultException.Kind.MALFORMED);
            byte[] c = container(vk, random(10));
            byte[] future = c.clone();
            future[4] = 2;
            assertRefused(vk, future, VaultException.Kind.UNSUPPORTED);
        }
    }

    @Test
    void hostileHeaderLengthsAreRefusedBeforeAllocating() {
        byte[] hostile = new byte[4 + 1 + 16 + 4 + 4];
        System.arraycopy("ETVG".getBytes(), 0, hostile, 0, 4);
        hostile[4] = 1;
        hostile[hostile.length - 4] = 0x7f; // length 0x7f000000
        VaultException e = assertThrows(VaultException.class, () -> FileHeader.readFrom(new ByteArrayInputStream(hostile)));
        assertEquals(VaultException.Kind.MALFORMED, e.kind());
    }

    @Test
    void aBrokenSourceIsAnIoProblemNotTampering() throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] c = container(vk, random(2 * FileCrypto.SEGMENT_BYTES));
            FileHeader header = FileHeader.readFrom(new ByteArrayInputStream(c));
            int body = header.encode().length;
            InputStream failing = new InputStream() {
                int position = body;

                @Override
                public int read() throws IOException {
                    if (position > body + 5000) {
                        throw new IOException("connection reset");
                    }
                    return c[position++] & 0xff;
                }
            };
            IOException e = assertThrows(IOException.class,
                    () -> FileCrypto.decrypt(USER, vk, header, failing, OutputStream.nullOutputStream()));
            assertEquals("connection reset", e.getMessage());
        }
    }

    @Test
    void rewrappingTheDekKeepsTheFileReadableUnderTheNewKeyOnly() throws IOException {
        try (VaultKey oldKey = VaultKey.generate(); VaultKey newKey = VaultKey.generate()) {
            byte[] plain = random(5000);
            ByteArrayOutputStream h = new ByteArrayOutputStream();
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            FileHeader header = FileCrypto.encrypt(USER, oldKey, 1, META, new ByteArrayInputStream(plain), h, b);
            FileHeader rewrapped = FileCrypto.rewrapDek(USER, oldKey, newKey, 2, header);
            assertEquals(2, rewrapped.vaultKeyVersion());
            // The body is untouched. It opens with the re-wrapped header and the new key only.
            ByteArrayOutputStream back = new ByteArrayOutputStream();
            FileCrypto.decrypt(USER, newKey, rewrapped, new ByteArrayInputStream(b.toByteArray()), back);
            assertArrayEquals(plain, back.toByteArray());
            assertEquals(META, FileCrypto.readMetadata(USER, newKey, rewrapped));
            assertThrows(VaultException.class, () -> FileCrypto.readMetadata(USER, oldKey, rewrapped));
            assertThrows(VaultException.class, () -> FileCrypto.decrypt(USER, oldKey, rewrapped,
                    new ByteArrayInputStream(b.toByteArray()), OutputStream.nullOutputStream()));
        }
    }

    @Test
    void invalidMetadataTextIsRefusedWhenWriting() {
        assertThrows(IllegalArgumentException.class,
                () -> new FileMetadata("x".repeat(FileMetadata.MAX_NAME_BYTES + 1), "", 1, 1, "").encode());
        assertThrows(IllegalArgumentException.class,
                () -> new FileMetadata("a", "x".repeat(FileMetadata.MAX_PATH_BYTES + 1), 1, 1, "").encode());
        assertThrows(IllegalArgumentException.class,
                () -> new FileMetadata("a", "", 1, 1, "x".repeat(FileMetadata.MAX_MIME_BYTES + 1)).encode());
        // Exactly at the limits is fine, and a header can carry it.
        FileMetadata biggest = new FileMetadata("n".repeat(FileMetadata.MAX_NAME_BYTES), "p".repeat(FileMetadata.MAX_PATH_BYTES),
                1, 1, "m".repeat(FileMetadata.MAX_MIME_BYTES));
        assertEquals(biggest, FileMetadata.decode(biggest.encode()));
    }
}
