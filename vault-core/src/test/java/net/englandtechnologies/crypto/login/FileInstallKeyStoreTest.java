package net.englandtechnologies.crypto.login;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Optional;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FileInstallKeyStoreTest {

    @TempDir
    Path dir;

    private static boolean posix(Path p) {
        return p.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    @Test
    void thereIsNoKeyUntilOneIsCreated() throws Exception {
        assertTrue(new FileInstallKeyStore(dir.resolve("keys")).load().isEmpty());
    }

    @Test
    void aCreatedKeyComesBackAfterARestartWithTheSameThumbprint() throws Exception {
        Path folder = dir.resolve("keys");
        String thumbprint;
        byte[] publicKey;
        try (SigningKey created = new FileInstallKeyStore(folder).create()) {
            thumbprint = created.thumbprint();
            publicKey = created.publicKey();
        }
        try (SigningKey loaded = new FileInstallKeyStore(folder).load().orElseThrow()) {
            assertEquals(thumbprint, loaded.thumbprint());
            assertArrayEquals(publicKey, loaded.publicKey());
        }
    }

    @Test
    void theFileAndFolderAreOwnerOnlyAndNoTemporaryFileIsLeft() throws Exception {
        Assumptions.assumeTrue(posix(dir));
        Path folder = dir.resolve("keys");
        FileInstallKeyStore store = new FileInstallKeyStore(folder);
        store.create().close();
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(store.file())));
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(folder)));
        assertEquals(40, Files.size(store.file()));
        try (Stream<Path> list = Files.list(folder)) {
            assertEquals(1, list.count());
        }
    }

    @Test
    void aSecondCreateNeverReplacesTheKey() throws Exception {
        FileInstallKeyStore store = new FileInstallKeyStore(dir.resolve("keys"));
        String first;
        try (SigningKey key = store.create()) {
            first = key.thumbprint();
        }
        InstallKeyStore.InstallKeyException e = assertThrows(InstallKeyStore.InstallKeyException.class, store::create);
        assertFalse(e.isDamaged());
        try (SigningKey key = store.load().orElseThrow()) {
            assertEquals(first, key.thumbprint());
        }
    }

    @Test
    void loadOrCreateCreatesOnceAndThenLoads() throws Exception {
        FileInstallKeyStore store = new FileInstallKeyStore(dir.resolve("keys"));
        String a;
        String b;
        try (SigningKey k = store.loadOrCreate()) {
            a = k.thumbprint();
        }
        try (SigningKey k = store.loadOrCreate()) {
            b = k.thumbprint();
        }
        assertEquals(a, b);
    }

    @Test
    void aDamagedFileIsReportedAndNeverReplacedUntilTheCallerAsks() throws Exception {
        Path folder = dir.resolve("keys");
        FileInstallKeyStore store = new FileInstallKeyStore(folder);
        String original;
        try (SigningKey k = store.create()) {
            original = k.thumbprint();
        }
        byte[] good = Files.readAllBytes(store.file());
        byte[][] damaged = {Arrays.copyOf(good, 39), Arrays.copyOf(good, 41), new byte[0], wrongMagic(good)};
        for (byte[] bytes : damaged) {
            Files.write(store.file(), bytes);
            InstallKeyStore.InstallKeyException e = assertThrows(InstallKeyStore.InstallKeyException.class, store::load);
            assertTrue(e.isDamaged());
            assertThrows(InstallKeyStore.InstallKeyException.class, store::loadOrCreate);
            assertThrows(InstallKeyStore.InstallKeyException.class, store::create);
            assertArrayEquals(bytes, Files.readAllBytes(store.file()), "a damaged file must not be touched without a request");
        }
        try (SigningKey replaced = store.replaceDamaged()) {
            assertNotEquals(original, replaced.thumbprint());
        }
        assertTrue(store.load().isPresent());
    }

    private static byte[] wrongMagic(byte[] good) {
        byte[] copy = good.clone();
        copy[0] ^= 1;
        return copy;
    }

    @Test
    void aFileThatOthersCanReadIsTightenedBeforeUse() throws Exception {
        Assumptions.assumeTrue(posix(dir));
        FileInstallKeyStore store = new FileInstallKeyStore(dir.resolve("keys"));
        store.create().close();
        Files.setPosixFilePermissions(store.file(), PosixFilePermissions.fromString("rw-r--r--"));
        store.load().orElseThrow().close();
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(store.file())));
    }

    @Test
    void aSymbolicLinkInPlaceOfTheFileIsRefused() throws Exception {
        Assumptions.assumeTrue(posix(dir));
        Path folder = Files.createDirectories(dir.resolve("keys"));
        Path target = Files.write(dir.resolve("elsewhere"), new byte[40]);
        Files.createSymbolicLink(folder.resolve(FileInstallKeyStore.FILE_NAME), target);
        FileInstallKeyStore store = new FileInstallKeyStore(folder);
        assertTrue(assertThrows(InstallKeyStore.InstallKeyException.class, store::load).isDamaged());
        assertThrows(InstallKeyStore.InstallKeyException.class, store::create);
    }

    @Test
    void theSeedNeverAppearsInAMessageOrToString() throws Exception {
        FileInstallKeyStore store = new FileInstallKeyStore(dir.resolve("keys"));
        store.create().close();
        String seedHex = HexFormat.of().formatHex(Arrays.copyOfRange(Files.readAllBytes(store.file()), 8, 40));
        assertFalse(store.toString().contains(seedHex));
        Files.write(store.file(), new byte[3]);
        InstallKeyStore.InstallKeyException e = assertThrows(InstallKeyStore.InstallKeyException.class, store::load);
        assertFalse(e.getMessage().contains(seedHex));
        assertFalse(store.toString().contains(dir.toString()), "only the file name is shown");
    }

    @Test
    void aFolderThatCannotBeWrittenFailsClosed() throws Exception {
        Assumptions.assumeTrue(posix(dir));
        Assumptions.assumeFalse("root".equals(System.getProperty("user.name")));
        Path folder = Files.createDirectories(dir.resolve("locked"));
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("r-x------"));
        try {
            assertThrows(InstallKeyStore.InstallKeyException.class, () -> new FileInstallKeyStore(folder).create());
        } finally {
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        }
    }

    @Test
    void optionalEmptyIsTheOnlyAnswerForAMissingFile() throws Exception {
        Optional<SigningKey> none = new FileInstallKeyStore(dir.resolve("never")).load();
        assertTrue(none.isEmpty());
    }
}
