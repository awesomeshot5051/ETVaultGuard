package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.login.FileInstallKeyStore;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The install key at start up, and the rule that a damaged key is replaced only when the person agrees. */
class InstallBindingTest {

    @TempDir
    Path dir;

    private FileInstallKeyStore store() {
        return new FileInstallKeyStore(dir.resolve("install"));
    }

    @Test
    void theFirstRunCreatesAKeyAndTheNextRunLoadsTheSame() {
        InstallBinding first = InstallBinding.open(store());
        assertEquals(InstallBinding.State.READY, first.state());
        InstallBinding second = InstallBinding.open(store());
        assertEquals(first.thumbprint().orElseThrow(), second.thumbprint().orElseThrow());
    }

    @Test
    void aDamagedKeyIsReportedAndLeftAloneByOpen() throws Exception {
        InstallBinding.open(store());
        Path file = store().file();
        Files.write(file, new byte[]{1, 2, 3});

        InstallBinding binding = InstallBinding.open(store());

        assertEquals(InstallBinding.State.DAMAGED, binding.state());
        assertTrue(binding.thumbprint().isEmpty());
        binding.acceptNonce("bm9uY2UtMQ");
        assertFalse(binding.canProve(), "no key, no proofs");
        assertArrayEquals(new byte[]{1, 2, 3}, Files.readAllBytes(file), "open() must not touch a damaged file");
    }

    @Test
    void aDamagedKeyIsNotReplacedWithoutTheUsersYes() throws Exception {
        InstallBinding.open(store());
        Path file = store().file();
        Files.write(file, new byte[]{9, 9});
        InstallBinding binding = InstallBinding.open(store());
        AtomicInteger asked = new AtomicInteger();

        assertFalse(binding.repairDamagedKey(() -> {
            asked.incrementAndGet();
            return false;
        }));

        assertEquals(1, asked.get(), "the person was asked");
        assertEquals(InstallBinding.State.DAMAGED, binding.state());
        assertArrayEquals(new byte[]{9, 9}, Files.readAllBytes(file), "Cancel leaves the file exactly as it was");
    }

    @Test
    void aConfirmedReplacementMakesANewKeyAndForgetsWhichSessionsWereBound() throws Exception {
        String original = InstallBinding.open(store()).thumbprint().orElseThrow();
        Files.write(store().file(), new byte[]{9, 9});
        InstallBinding binding = InstallBinding.open(store());

        assertTrue(binding.repairDamagedKey(() -> true));

        assertEquals(InstallBinding.State.READY, binding.state());
        assertNotEquals(original, binding.thumbprint().orElseThrow());
        assertEquals(binding.thumbprint().orElseThrow(), InstallBinding.open(store()).thumbprint().orElseThrow(), "and it was stored");
    }

    @Test
    void theConfirmationIsNotEvenAskedWhenTheKeyIsNotDamaged() {
        InstallBinding binding = InstallBinding.open(store());
        AtomicInteger asked = new AtomicInteger();
        assertFalse(binding.repairDamagedKey(() -> {
            asked.incrementAndGet();
            return true;
        }));
        assertEquals(0, asked.get());
        assertFalse(InstallBinding.off().repairDamagedKey(() -> true));
    }

    @Test
    void theWarningSaysWhatReplacingCosts() {
        String warning = InstallBinding.damagedKeyWarning();
        assertTrue(warning.contains("stops working") || warning.contains("stop working"), warning);
        assertTrue(warning.toLowerCase().contains("sign in again"), warning);
        assertTrue(warning.toLowerCase().contains("password"), warning);
    }

    @Test
    void aFolderThatCannotBeWrittenMeansNoBindingNotACrash() throws Exception {
        Assumptions.assumeTrue(dir.getFileSystem().supportedFileAttributeViews().contains("posix"));
        Assumptions.assumeFalse("root".equals(System.getProperty("user.name")));
        Path locked = Files.createDirectories(dir.resolve("locked"));
        Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("r-x------"));
        try {
            InstallBinding binding = InstallBinding.open(new FileInstallKeyStore(locked));
            assertEquals(InstallBinding.State.UNAVAILABLE, binding.state());
            assertFalse(binding.canProve());
        } finally {
            Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("rwx------"));
        }
    }
}
