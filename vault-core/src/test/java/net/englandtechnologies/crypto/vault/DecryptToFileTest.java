package net.englandtechnologies.crypto.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * decryptToFile must never leave unverified plaintext at the target, and must not leave plaintext
 * behind in the scratch directory.
 */
class DecryptToFileTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final FileMetadata META = new FileMetadata("a.bin", "", 0, 0, "");

    private static byte[] container(VaultKey vk, byte[] plain) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        FileCrypto.encrypt(USER, vk, 1, META, new ByteArrayInputStream(plain), out);
        return out.toByteArray();
    }

    private static byte[] random(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b;
    }

    private static long count(Path dir) throws IOException {
        try (Stream<Path> files = Files.list(dir)) {
            return files.count();
        }
    }

    @Test
    void successPutsTheFileInPlaceAndLeavesNoScratch(@TempDir Path scratch, @TempDir Path out) throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] plain = random(3 * FileCrypto.SEGMENT_BYTES + 5);
            Path target = out.resolve("result.bin");
            FileMetadata meta = FileCrypto.decryptToFile(USER, vk, new ByteArrayInputStream(container(vk, plain)), target, scratch);
            assertEquals(META, meta);
            assertArrayEquals(plain, Files.readAllBytes(target));
            assertEquals(0, count(scratch));
            assertEquals(1, count(out), "no .part file may be left beside the target");
        }
    }

    @Test
    void aTamperedBodyLeavesNothingAtTheTargetAndNothingInScratch(@TempDir Path scratch, @TempDir Path out) throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] c = container(vk, random(3 * FileCrypto.SEGMENT_BYTES + 5));
            // Damage the last segment, so earlier segments were already decrypted when it fails.
            c[c.length - 3] ^= 0x01;
            Path target = out.resolve("result.bin");
            VaultException e = assertThrows(VaultException.class,
                    () -> FileCrypto.decryptToFile(USER, vk, new ByteArrayInputStream(c), target, scratch));
            assertEquals(VaultException.Kind.AUTHENTICATION_FAILED, e.kind());
            assertFalse(Files.exists(target));
            assertEquals(0, count(scratch));
            assertEquals(0, count(out));
        }
    }

    @Test
    void aFailureKeepsAnExistingFileAtTheTarget(@TempDir Path scratch, @TempDir Path out) throws IOException {
        try (VaultKey vk = VaultKey.generate(); VaultKey wrong = VaultKey.generate()) {
            Path target = out.resolve("result.bin");
            Files.writeString(target, "keep me");
            assertThrows(VaultException.class, () -> FileCrypto.decryptToFile(USER, wrong,
                    new ByteArrayInputStream(container(vk, random(100))), target, scratch));
            assertEquals("keep me", Files.readString(target));
            assertEquals(0, count(scratch));
        }
    }

    @Test
    void aSuccessReplacesAnExistingFile(@TempDir Path scratch, @TempDir Path out) throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            Path target = out.resolve("result.bin");
            Files.writeString(target, "old");
            byte[] plain = random(1000);
            FileCrypto.decryptToFile(USER, vk, new ByteArrayInputStream(container(vk, plain)), target, scratch);
            assertArrayEquals(plain, Files.readAllBytes(target));
        }
    }

    @Test
    void aBrokenSourceIsAnIoErrorAndCleansUp(@TempDir Path scratch, @TempDir Path out) throws IOException {
        try (VaultKey vk = VaultKey.generate()) {
            byte[] c = container(vk, random(2 * FileCrypto.SEGMENT_BYTES));
            FileHeader header = FileHeader.readFrom(new ByteArrayInputStream(c));
            int body = header.encode().length;
            java.io.InputStream failing = new java.io.InputStream() {
                int position = body;

                @Override
                public int read() throws IOException {
                    if (position > body + 5000) {
                        throw new IOException("connection reset");
                    }
                    return c[position++] & 0xff;
                }
            };
            Path target = out.resolve("result.bin");
            assertThrows(IOException.class, () -> FileCrypto.decryptToFile(USER, vk, header, failing, target, scratch));
            assertFalse(Files.exists(target));
            assertEquals(0, count(scratch));
        }
    }

    @Test
    void worksAcrossFileSystems(@TempDir Path out) throws IOException {
        // /dev/shm is a different file system from a normal disk on Linux, which forces the copy-then-rename path.
        Path shm = Path.of("/dev/shm");
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.isDirectory(shm) && Files.isWritable(shm));
        org.junit.jupiter.api.Assumptions.assumeTrue(!Files.getFileStore(shm).equals(Files.getFileStore(out)));
        Path scratch = Files.createTempDirectory(shm, "etvg-test-");
        try (VaultKey vk = VaultKey.generate()) {
            byte[] plain = random(2 * FileCrypto.SEGMENT_BYTES + 1);
            Path target = out.resolve("result.bin");
            FileCrypto.decryptToFile(USER, vk, new ByteArrayInputStream(container(vk, plain)), target, scratch);
            assertArrayEquals(plain, Files.readAllBytes(target));
            assertEquals(0, count(scratch));
            assertEquals(1, count(out), "the .part file must be gone");
            // And a failure across file systems also leaves nothing.
            byte[] bad = container(vk, random(2 * FileCrypto.SEGMENT_BYTES));
            bad[bad.length - 2] ^= 1;
            Path target2 = out.resolve("second.bin");
            assertThrows(VaultException.class,
                    () -> FileCrypto.decryptToFile(USER, vk, new ByteArrayInputStream(bad), target2, scratch));
            assertFalse(Files.exists(target2));
            assertEquals(0, count(scratch));
        } finally {
            Files.deleteIfExists(scratch);
        }
    }

    @Test
    void theScratchFileIsNotWorldReadable(@TempDir Path scratch, @TempDir Path out) throws IOException {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        Path probe = Files.createTempFile(scratch, "etvg-", ".tmp");
        assertTrue(Files.getPosixFilePermissions(probe).stream().noneMatch(p -> p.name().startsWith("OTHERS") || p.name().startsWith("GROUP")));
        Files.delete(probe);
    }
}
