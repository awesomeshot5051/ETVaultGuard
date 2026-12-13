package net.englandtechnologies.crypto.vault;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/**
 * Garbage must never cause anything but a clean {@link VaultException}: no huge allocation, no
 * negative array size, no hang. A bad length field is the classic way to make a parser reserve
 * gigabytes, so lengths are checked against fixed limits before any buffer is made.
 */
class MalformedInputFuzzTest {

    private static final java.time.Duration LIMIT = java.time.Duration.ofSeconds(60);

    private static long seed() {
        long seed = new SecureRandom().nextLong();
        System.out.println("fuzz seed " + seed + " (use it to reproduce a failure)");
        return seed;
    }

    @Test
    void randomBytesNeverBreakTheMetadataDecoder() {
        Random random = new Random(seed());
        byte[] valid = new FileMetadata("a.txt", "dir", 5, 6, "text/plain").encode();
        assertTimeoutPreemptively(LIMIT, () -> {
            for (int i = 0; i < 100_000; i++) {
                byte[] bytes;
                switch (i % 3) {
                    case 0 -> {
                        bytes = new byte[random.nextInt(300)];
                        random.nextBytes(bytes);
                    }
                    case 1 -> {
                        // Right version byte, then garbage.
                        bytes = new byte[1 + random.nextInt(300)];
                        random.nextBytes(bytes);
                        bytes[0] = 1;
                    }
                    default -> {
                        // A valid encoding with a few bytes changed, which is how a damaged length shows up.
                        bytes = valid.clone();
                        for (int k = 0; k < 1 + random.nextInt(4); k++) {
                            bytes[random.nextInt(bytes.length)] = (byte) random.nextInt(256);
                        }
                    }
                }
                try {
                    FileMetadata.decode(bytes);
                } catch (VaultException expected) {
                    // The only acceptable failure.
                }
            }
        });
    }

    @Test
    void randomBytesNeverBreakTheHeaderReader() {
        Random random = new Random(seed());
        assertTimeoutPreemptively(LIMIT, () -> {
            for (int i = 0; i < 100_000; i++) {
                byte[] bytes = new byte[random.nextInt(400)];
                random.nextBytes(bytes);
                if (i % 2 == 0 && bytes.length >= 5) {
                    System.arraycopy("ETVG".getBytes(), 0, bytes, 0, 4);
                    bytes[4] = 1;
                }
                try {
                    FileHeader.readFrom(new ByteArrayInputStream(bytes));
                } catch (VaultException expected) {
                    // The only acceptable failure.
                }
            }
        });
    }

    @Test
    void everyLengthFieldAboveItsLimitIsRefusedWithoutAllocating() {
        // Header: wrapped key length, then metadata length.
        for (int length : new int[]{FileHeader.MAX_WRAPPED_DEK + 1, Integer.MAX_VALUE, -1, Integer.MIN_VALUE}) {
            ByteBuffer b = ByteBuffer.allocate(4 + 1 + 16 + 4 + 4).put("ETVG".getBytes()).put((byte) 1)
                    .put(new byte[16]).putInt(1).putInt(length);
            VaultException e = assertThrows(VaultException.class, () -> FileHeader.readFrom(new ByteArrayInputStream(b.array())));
            assertEquals(VaultException.Kind.MALFORMED, e.kind());
        }
        for (int length : new int[]{FileHeader.MAX_ENC_METADATA + 1, Integer.MAX_VALUE, -1}) {
            ByteBuffer b = ByteBuffer.allocate(4 + 1 + 16 + 4 + 4 + 60 + 4).put("ETVG".getBytes()).put((byte) 1)
                    .put(new byte[16]).putInt(1).putInt(60).put(new byte[60]).putInt(length);
            VaultException e = assertThrows(VaultException.class, () -> FileHeader.readFrom(new ByteArrayInputStream(b.array())));
            assertEquals(VaultException.Kind.MALFORMED, e.kind());
        }
        // Metadata: each text length.
        int[] limits = {FileMetadata.MAX_NAME_BYTES, FileMetadata.MAX_PATH_BYTES, FileMetadata.MAX_MIME_BYTES};
        for (int field = 0; field < 3; field++) {
            ByteBuffer b = ByteBuffer.allocate(1 + 3 * 4 + 16);
            b.put((byte) 1);
            for (int f = 0; f < 3; f++) {
                b.putInt(f == field ? limits[f] + 1 : 0);
            }
            b.putLong(0).putLong(0);
            VaultException e = assertThrows(VaultException.class, () -> FileMetadata.decode(b.array()));
            assertEquals(VaultException.Kind.MALFORMED, e.kind());
        }
        assertThrows(VaultException.class, () -> FileMetadata.decode(new byte[FileMetadata.MAX_ENCODED_BYTES + 1]));
    }

    @Test
    void aHeaderAtTheLargestAllowedSizeButCutShortIsMalformedNotAHang() {
        ByteBuffer b = ByteBuffer.allocate(4 + 1 + 16 + 4 + 4 + 60 + 4).put("ETVG".getBytes()).put((byte) 1)
                .put(new byte[16]).putInt(1).putInt(60).put(new byte[60]).putInt(FileHeader.MAX_ENC_METADATA);
        VaultException e = assertThrows(VaultException.class, () -> FileHeader.readFrom(new ByteArrayInputStream(b.array())));
        assertEquals(VaultException.Kind.MALFORMED, e.kind());
    }

    @Test
    void anIoFailureWhileReadingAHeaderIsStillAnIoFailure() {
        java.io.InputStream broken = new java.io.InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("disk gone");
            }
        };
        assertThrows(IOException.class, () -> FileHeader.readFrom(broken));
    }
}
