package net.englandtechnologies.crypto.vault;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The encrypted folder tree: what it hides, what it refuses, and that nothing but a clean VaultException comes
 * out of damaged or hostile input.
 */
class VaultIndexTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");

    private static List<VaultEntry> sample() {
        UUID docs = UUID.randomUUID();
        List<VaultEntry> entries = new ArrayList<>();
        entries.add(VaultEntry.folder(docs, VaultEntry.ROOT, "Documents", 1_700_000_000_000L));
        entries.add(VaultEntry.file(UUID.randomUUID(), docs, "taxes 2026.pdf", UUID.randomUUID(), 123_456, 1_700_000_100_000L, "application/pdf"));
        entries.add(VaultEntry.file(UUID.randomUUID(), VaultEntry.ROOT, "Ünïcödé ① notes.txt", UUID.randomUUID(), 0, 5, "").withTrashedAt(1_700_000_200_000L));
        return entries;
    }

    private static VaultException refused(Runnable action, VaultException.Kind kind) {
        VaultException e = assertThrows(VaultException.class, action::run);
        assertEquals(kind, e.kind());
        return e;
    }

    @Test
    void theTreeComesBackExactly() {
        try (VaultKey key = VaultKey.generate()) {
            List<VaultEntry> entries = sample();
            VaultIndex.Loaded loaded = VaultIndex.open(USER, key, 1, VaultIndex.seal(USER, key, 1, 7, entries));
            assertEquals(7, loaded.revision());
            assertEquals(entries, loaded.entries());
        }
    }

    @Test
    void anEmptyVaultIsAValidIndex() {
        try (VaultKey key = VaultKey.generate()) {
            VaultIndex.Loaded loaded = VaultIndex.open(USER, key, 1, VaultIndex.seal(USER, key, 1, 1, List.of()));
            assertTrue(loaded.entries().isEmpty());
        }
    }

    @Test
    void theFileIsPaddedSoTheExactCountIsNotVisible() {
        try (VaultKey key = VaultKey.generate()) {
            List<VaultEntry> one = List.of(sample().getFirst());
            int lengthOne = VaultIndex.seal(USER, key, 1, 1, one).length;
            int lengthThree = VaultIndex.seal(USER, key, 1, 1, sample()).length;
            assertEquals(lengthOne, lengthThree, "one entry and three entries look alike on disk");
            assertEquals(0, (lengthOne - 13 - 12 - 16) % 4096, "plaintext is a whole number of 4 KiB blocks");
        }
    }

    @Test
    void theNamesAreNotInTheFile() {
        try (VaultKey key = VaultKey.generate()) {
            String text = new String(VaultIndex.seal(USER, key, 1, 1, sample()), StandardCharsets.ISO_8859_1);
            assertFalse(text.contains("Documents"));
            assertFalse(text.contains("taxes"));
            assertFalse(text.contains("pdf"));
        }
    }

    @Test
    void sealingTwiceGivesDifferentBytes() {
        try (VaultKey key = VaultKey.generate()) {
            assertFalse(Arrays.equals(VaultIndex.seal(USER, key, 1, 1, sample()), VaultIndex.seal(USER, key, 1, 1, sample())));
        }
    }

    @Test
    void aWrongKeyAnotherAccountOrAnotherKeyVersionDoesNotOpenIt() {
        try (VaultKey key = VaultKey.generate(); VaultKey other = VaultKey.generate()) {
            byte[] file = VaultIndex.seal(USER, key, 1, 3, sample());
            refused(() -> VaultIndex.open(USER, other, 1, file), VaultException.Kind.AUTHENTICATION_FAILED);
            refused(() -> VaultIndex.open(UUID.randomUUID(), key, 1, file), VaultException.Kind.AUTHENTICATION_FAILED);
            refused(() -> VaultIndex.open(USER, key, 2, file), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void theRevisionInTheClearCannotBeEditedWithoutBreakingTheTag() {
        try (VaultKey key = VaultKey.generate()) {
            byte[] file = VaultIndex.seal(USER, key, 1, 3, sample());
            byte[] edited = file.clone();
            edited[5 + 7] = 9; // last byte of the revision: 3 becomes 9
            refused(() -> VaultIndex.open(USER, key, 1, edited), VaultException.Kind.AUTHENTICATION_FAILED);
        }
    }

    @Test
    void everyChangedByteIsRefused() {
        try (VaultKey key = VaultKey.generate()) {
            byte[] file = VaultIndex.seal(USER, key, 1, 3, sample());
            for (int i = 0; i < file.length; i += (i < 64 ? 1 : 97)) {
                byte[] bad = file.clone();
                bad[i] ^= 0x01;
                assertThrows(VaultException.class, () -> VaultIndex.open(USER, key, 1, bad), "byte " + i);
            }
            // The last byte too (the end of the tag).
            byte[] lastByte = file.clone();
            lastByte[lastByte.length - 1] ^= 1;
            assertThrows(VaultException.class, () -> VaultIndex.open(USER, key, 1, lastByte));
        }
    }

    @Test
    void truncationAndExtensionAreRefused() {
        try (VaultKey key = VaultKey.generate()) {
            byte[] file = VaultIndex.seal(USER, key, 1, 3, sample());
            assertThrows(VaultException.class, () -> VaultIndex.open(USER, key, 1, Arrays.copyOf(file, file.length - 1)));
            assertThrows(VaultException.class, () -> VaultIndex.open(USER, key, 1, Arrays.copyOf(file, file.length + 1)));
            assertThrows(VaultException.class, () -> VaultIndex.open(USER, key, 1, Arrays.copyOf(file, 20)));
            assertThrows(VaultException.class, () -> VaultIndex.open(USER, key, 1, new byte[0]));
        }
    }

    @Test
    void notAnIndexAndANewerVersionAreRecognized() {
        try (VaultKey key = VaultKey.generate()) {
            byte[] file = VaultIndex.seal(USER, key, 1, 3, sample());
            byte[] notIndex = file.clone();
            notIndex[0] = 'X';
            refused(() -> VaultIndex.open(USER, key, 1, notIndex), VaultException.Kind.MALFORMED);
            byte[] future = file.clone();
            future[4] = 2;
            refused(() -> VaultIndex.open(USER, key, 1, future), VaultException.Kind.UNSUPPORTED);
        }
    }

    @Test
    void anOlderValidIndexStillOpensAndShowsItsRevision() {
        // Rollback cannot be prevented by the format. What it can do is show the revision, so the caller can notice.
        try (VaultKey key = VaultKey.generate()) {
            byte[] older = VaultIndex.seal(USER, key, 1, 4, sample());
            assertEquals(4, VaultIndex.open(USER, key, 1, older).revision());
        }
    }

    // ------------------------------------------------------------------ limits

    @Test
    void theEntryLimitsAreEnforcedWhenSealing() {
        try (VaultKey key = VaultKey.generate()) {
            UUID id = UUID.randomUUID();
            assertThrows(IllegalArgumentException.class, () -> VaultIndex.seal(USER, key, 1, 1,
                    List.of(VaultEntry.folder(id, VaultEntry.ROOT, "x".repeat(FileMetadata.MAX_NAME_BYTES + 1), 0))));
            assertThrows(IllegalArgumentException.class, () -> VaultIndex.seal(USER, key, 1, 1,
                    List.of(VaultEntry.folder(id, VaultEntry.ROOT, "", 0))));
            assertThrows(IllegalArgumentException.class, () -> VaultIndex.seal(USER, key, 1, 1,
                    List.of(VaultEntry.file(id, VaultEntry.ROOT, "a", UUID.randomUUID(), 1, 1, "m".repeat(FileMetadata.MAX_MIME_BYTES + 1)))));
            assertThrows(IllegalArgumentException.class, () -> VaultIndex.seal(USER, key, 1, 1,
                    List.of(VaultEntry.folder(id, VaultEntry.ROOT, "a", 0), VaultEntry.folder(id, VaultEntry.ROOT, "b", 0))),
                    "the same id twice");
            // Exactly at the limits is fine.
            VaultIndex.seal(USER, key, 1, 1, List.of(VaultEntry.file(id, VaultEntry.ROOT, "n".repeat(FileMetadata.MAX_NAME_BYTES),
                    UUID.randomUUID(), 1, 1, "m".repeat(FileMetadata.MAX_MIME_BYTES))));
        }
    }

    @Test
    void aRecordCannotUseTheRootIdOrNegativeNumbers() {
        assertThrows(IllegalArgumentException.class, () -> VaultEntry.folder(VaultEntry.ROOT, VaultEntry.ROOT, "x", 0));
        assertThrows(IllegalArgumentException.class, () -> VaultEntry.file(UUID.randomUUID(), VaultEntry.ROOT, "x", UUID.randomUUID(), -1, 0, ""));
    }

    @Test
    void manyEntriesRoundTrip() {
        try (VaultKey key = VaultKey.generate()) {
            List<VaultEntry> many = new ArrayList<>();
            for (int i = 0; i < 20_000; i++) {
                many.add(VaultEntry.file(UUID.randomUUID(), VaultEntry.ROOT, "file " + i + ".txt", UUID.randomUUID(), i, i, "text/plain"));
            }
            assertEquals(many, VaultIndex.open(USER, key, 1, VaultIndex.seal(USER, key, 1, 1, many)).entries());
        }
    }

    // ------------------------------------------------------------------ hostile input

    @Test
    void garbageInsideAValidlySealedIndexIsAlsoRefusedCleanly() throws Exception {
        // Someone with the key (this program, or a bug) could seal nonsense. The reader must still not misbehave.
        try (VaultKey key = VaultKey.generate()) {
            Random random = new Random(new SecureRandom().nextLong());
            for (int i = 0; i < 2000; i++) {
                byte[] plain = new byte[4096];
                random.nextBytes(plain);
                if (i % 2 == 0) {
                    plain[0] = 0;
                    plain[1] = 0;
                    plain[2] = 0;
                    plain[3] = (byte) random.nextInt(4); // a plausible small count, then garbage
                }
                byte[] file = sealRaw(key, 1, 1, plain);
                try {
                    VaultIndex.open(USER, key, 1, file);
                } catch (VaultException expected) {
                    // The only acceptable failure.
                }
            }
        }
    }

    @Test
    void hostileCountsAndLengthsInsideTheIndexAreRefusedBeforeAllocating() throws Exception {
        try (VaultKey key = VaultKey.generate()) {
            for (int count : new int[]{Integer.MAX_VALUE, -1, VaultIndex.MAX_ENTRIES + 1}) {
                byte[] plain = new byte[4096];
                java.nio.ByteBuffer.wrap(plain).putInt(count);
                refused(() -> VaultIndex.open(USER, key, 1, sealRawUnchecked(key, 1, 1, plain)), VaultException.Kind.MALFORMED);
            }
            // One entry whose name length is huge.
            java.nio.ByteBuffer b = java.nio.ByteBuffer.allocate(4096);
            b.putInt(1).putLong(1).putLong(2).put((byte) 1).putLong(0).putLong(0).putLong(0).putLong(0).putLong(0).putLong(0).putLong(0)
                    .putInt(Integer.MAX_VALUE);
            refused(() -> VaultIndex.open(USER, key, 1, sealRawUnchecked(key, 1, 1, b.array())), VaultException.Kind.MALFORMED);
        }
    }

    @Test
    void nonZeroPaddingIsRefused() throws Exception {
        try (VaultKey key = VaultKey.generate()) {
            byte[] plain = new byte[4096];
            plain[3] = 0; // zero entries
            plain[4000] = 1; // junk in the padding
            refused(() -> VaultIndex.open(USER, key, 1, sealRawUnchecked(key, 1, 1, plain)), VaultException.Kind.MALFORMED);
        }
    }

    @Test
    void duplicateIdsAndEmptyNamesInsideAreRefused() throws Exception {
        try (VaultKey key = VaultKey.generate()) {
            for (boolean duplicate : new boolean[]{true, false}) {
                java.nio.ByteBuffer b = java.nio.ByteBuffer.allocate(4096);
                b.putInt(duplicate ? 2 : 1);
                for (int i = 0; i < (duplicate ? 2 : 1); i++) {
                    b.putLong(5).putLong(6).put((byte) 2).putLong(0).putLong(0).putLong(0).putLong(0).putLong(0).putLong(0).putLong(0);
                    if (duplicate) {
                        b.putInt(1).put((byte) 'a');
                    } else {
                        b.putInt(0); // an empty name
                    }
                    b.putInt(0);
                }
                refused(() -> VaultIndex.open(USER, key, 1, sealRawUnchecked(key, 1, 1, b.array())), VaultException.Kind.MALFORMED);
            }
        }
    }

    @Test
    void randomBytesNeverBreakTheReader() {
        try (VaultKey key = VaultKey.generate()) {
            long seed = new SecureRandom().nextLong();
            System.out.println("index fuzz seed " + seed);
            Random random = new Random(seed);
            byte[] valid = VaultIndex.seal(USER, key, 1, 3, sample());
            for (int i = 0; i < 20_000; i++) {
                byte[] bytes;
                if (i % 2 == 0) {
                    bytes = new byte[random.nextInt(300)];
                    random.nextBytes(bytes);
                    if (bytes.length > 5) {
                        System.arraycopy("ETVI".getBytes(), 0, bytes, 0, 4);
                        bytes[4] = 1;
                    }
                } else {
                    bytes = valid.clone();
                    for (int k = 0; k < 1 + random.nextInt(4); k++) {
                        bytes[random.nextInt(bytes.length)] = (byte) random.nextInt(256);
                    }
                }
                try {
                    VaultIndex.open(USER, key, 1, bytes);
                } catch (VaultException expected) {
                    // The only acceptable failure.
                }
            }
        }
    }

    @Test
    void aHugeFileIsRefusedWithoutReadingIt() {
        try (VaultKey key = VaultKey.generate()) {
            // Not allocated for real: the check is on the length, so a long array of zeros stands in.
            byte[] big = new byte[(int) Math.min(VaultIndex.MAX_FILE_BYTES + 1, Integer.MAX_VALUE - 16)];
            refused(() -> VaultIndex.open(USER, key, 1, big), VaultException.Kind.MALFORMED);
        }
    }

    // ------------------------------------------------------------------ helpers

    /** Seals arbitrary plaintext the way the real code does, to test the reader against content it would never write. */
    private static byte[] sealRaw(VaultKey key, int keyVersion, long revision, byte[] plain) throws Exception {
        return sealRawUnchecked(key, keyVersion, revision, plain);
    }

    private static byte[] sealRawUnchecked(VaultKey key, int keyVersion, long revision, byte[] plain) {
        try {
            byte[] vk = key.copyBytes();
            byte[] derived = com.google.crypto.tink.subtle.Hkdf.computeHkdf("HmacSha256", vk, new byte[0],
                    "etvg-index-v1".getBytes(StandardCharsets.US_ASCII), 32);
            byte[] sealed = new com.google.crypto.tink.subtle.AesGcmJce(derived).encrypt(plain, VaultIndex.aad(USER, keyVersion, revision));
            java.nio.ByteBuffer file = java.nio.ByteBuffer.allocate(13 + sealed.length);
            file.put("ETVI".getBytes()).put((byte) 1).putLong(revision).put(sealed);
            return file.array();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ bounded in-memory read

    @Test
    void aFileReadsIntoMemoryUpToTheLimitAndNoFurther() throws IOException {
        try (VaultKey key = VaultKey.generate()) {
            byte[] plain = new byte[100_000];
            new Random(3).nextBytes(plain);
            ByteArrayOutputStream container = new ByteArrayOutputStream();
            FileCrypto.encrypt(USER, key, 1, new FileMetadata("a.bin", "", plain.length, 0, ""), new ByteArrayInputStream(plain), container);
            FileHeader header = FileHeader.readFrom(new ByteArrayInputStream(container.toByteArray()));
            int bodyStart = header.encode().length;
            byte[] body = Arrays.copyOfRange(container.toByteArray(), bodyStart, container.size());

            assertArrayEquals(plain, FileCrypto.decryptToBytes(USER, key, header, new ByteArrayInputStream(body), 100_000));
            assertThrows(FileCrypto.TooLargeException.class,
                    () -> FileCrypto.decryptToBytes(USER, key, header, new ByteArrayInputStream(body), 99_999));
            // Tampering gives an error and no content at all.
            byte[] bad = body.clone();
            bad[bad.length - 2] ^= 1;
            assertThrows(VaultException.class, () -> FileCrypto.decryptToBytes(USER, key, header, new ByteArrayInputStream(bad), 200_000));
        }
    }
}
