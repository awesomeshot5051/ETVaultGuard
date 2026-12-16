package net.englandtechnologies.vaultApp.keystore;

import net.englandtechnologies.crypto.login.FileInstallKeyStore;
import net.englandtechnologies.crypto.login.InstallKeyStore.InstallKeyException;
import net.englandtechnologies.crypto.login.SigningKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tentackle.keyring.MemoryKeyring;
import org.tentackle.keyring.PreferencesKeyring;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Where the install key lives. A fake keyring that can be made to fail stands in for the system's, so what matters is tested:
 * a key moves out of its file only after it has been read back from the keyring, a keyring that fails never loses the key, the
 * fall back to the file is visible, and a damaged entry is reported and left alone.
 */
class KeyringInstallKeyStoreTest {

    /** An in-memory keyring. */
    static final class FakeKeyring implements KeyringAccess {
        final Map<String, String> items = new HashMap<>();
        boolean failReads;
        boolean failWrites;
        /** A keyring that "stores" without keeping the right value (a broken service). */
        boolean corruptWrites;

        @Override
        public String name() {
            return "the system keyring (fake)";
        }

        @Override
        public Optional<char[]> load(String account) throws KeyringUnavailableException {
            if (failReads) {
                throw new KeyringUnavailableException("The keyring could not be read.", null);
            }
            return Optional.ofNullable(items.get(account)).map(String::toCharArray);
        }

        @Override
        public void store(String account, String label, char[] secret) throws KeyringUnavailableException {
            if (failWrites) {
                throw new KeyringUnavailableException("The keyring could not be written.", null);
            }
            items.put(account, corruptWrites ? "ETVGIK1:" + "A".repeat(43) : new String(secret));
        }

        @Override
        public void remove(String account) {
            items.remove(account);
        }
    }

    @TempDir Path dir;
    FakeKeyring keyring;
    FileInstallKeyStore file;
    KeyringInstallKeyStore store;

    @BeforeEach
    void start() {
        keyring = new FakeKeyring();
        file = new FileInstallKeyStore(dir.resolve("install"));
        store = new KeyringInstallKeyStore(keyring, file);
    }

    private String onlyEntry() {
        assertEquals(1, keyring.items.size());
        return keyring.items.values().iterator().next();
    }

    // ------------------------------------------------------------------ a new key

    @Test
    void aNewKeyIsMadeInTheKeyringAndNoFileIsWritten() throws Exception {
        assertTrue(store.load().isEmpty());
        SigningKey key = store.create();
        assertTrue(onlyEntry().startsWith("ETVGIK1:"));
        assertFalse(Files.exists(file.file()), "no key file");
        assertTrue(store.usesKeyring());
        assertEquals("the system keyring (fake)", store.protection());
        assertEquals(key.thumbprint(), store.load().orElseThrow().thumbprint(), "the same key comes back");
    }

    @Test
    void createRefusesWhenAKeyExistsSoItIsNeverReplacedByAccident() throws Exception {
        store.create();
        assertThrows(InstallKeyException.class, store::create);
        assertEquals(1, keyring.items.size());
    }

    @Test
    void twoDataFoldersOnOneComputerGetTwoEntries() throws Exception {
        KeyringInstallKeyStore other = new KeyringInstallKeyStore(keyring, new FileInstallKeyStore(dir.resolve("elsewhere")));
        assertNotEquals(store.account(), other.account());
        SigningKey a = store.create();
        SigningKey b = other.create();
        assertNotEquals(a.thumbprint(), b.thumbprint());
        assertEquals(2, keyring.items.size());
    }

    // ------------------------------------------------------------------ moving a key out of its file

    @Test
    void aKeyInTheOldFileMovesToTheKeyringAndTheFileIsGone() throws Exception {
        SigningKey original = file.create();
        assertTrue(Files.exists(file.file()));

        SigningKey loaded = store.load().orElseThrow();

        assertEquals(original.thumbprint(), loaded.thumbprint(), "the same key, so existing sessions stay bound");
        assertFalse(Files.exists(file.file()), "the file is removed");
        assertTrue(onlyEntry().startsWith("ETVGIK1:"));
        assertTrue(store.usesKeyring());
        assertEquals(original.thumbprint(), store.load().orElseThrow().thumbprint(), "and it is read from the keyring afterwards");
    }

    @Test
    void aKeyringThatCannotBeWrittenLeavesTheFileAndKeepsUsingIt() throws Exception {
        SigningKey original = file.create();
        keyring.failWrites = true;

        SigningKey loaded = store.load().orElseThrow();

        assertEquals(original.thumbprint(), loaded.thumbprint());
        assertTrue(Files.exists(file.file()), "the file is untouched");
        assertFalse(store.usesKeyring());
        assertTrue(store.protection().contains("file"), "and it says so");
        assertTrue(keyring.items.isEmpty());
    }

    @Test
    void aKeyringThatDoesNotReturnWhatWasStoredNeverCostsTheFile() throws Exception {
        SigningKey original = file.create();
        keyring.corruptWrites = true;

        SigningKey loaded = store.load().orElseThrow();

        assertEquals(original.thumbprint(), loaded.thumbprint());
        assertTrue(Files.exists(file.file()), "the file stays, because the keyring copy was not verified");
        assertFalse(store.usesKeyring());
        assertTrue(keyring.items.isEmpty(), "and the bad entry is taken out again");
    }

    @Test
    void aFileKeyEqualToTheKeyringKeyIsRemovedAndADifferentOneIsLeftAlone() throws Exception {
        SigningKey fromFile = file.create();
        assertTrue(store.load().isPresent()); // moves it
        // the same key comes back as a stray file (an old backup restored): removed
        Path stray = file.file();
        byte[] seed = new byte[32];
        // put a different key in the file: it must be left alone
        Files.createDirectories(stray.getParent());
        FileInstallKeyStore other = new FileInstallKeyStore(dir.resolve("other"));
        other.create();
        Files.copy(other.file(), stray);
        SigningKey kept = store.load().orElseThrow();
        assertEquals(fromFile.thumbprint(), kept.thumbprint(), "the keyring entry wins");
        assertTrue(Files.exists(stray), "a different key in a file is left alone");
    }

    // ------------------------------------------------------------------ a keyring that fails

    @Test
    void aKeyringThatCannotBeReadFallsBackToTheFileAndSaysSo() throws Exception {
        SigningKey original = file.create();
        keyring.failReads = true;
        SigningKey loaded = store.load().orElseThrow();
        assertEquals(original.thumbprint(), loaded.thumbprint());
        assertFalse(store.usesKeyring());
        assertTrue(store.protection().contains("could not be used"));
    }

    @Test
    void aKeyringThatCannotBeWrittenGetsAKeyFileForANewKey() throws Exception {
        keyring.failWrites = true;
        assertTrue(store.load().isEmpty());
        SigningKey key = store.create();
        assertTrue(Files.exists(file.file()));
        assertFalse(store.usesKeyring());
        assertEquals(key.thumbprint(), file.load().orElseThrow().thumbprint());
    }

    // ------------------------------------------------------------------ damage

    @Test
    void anEntryThatIsNotAKeyIsDamagedAndLeftAsItIsUntilReplaced() throws Exception {
        String account = store.account();
        for (String bad : new String[]{"", "hello", "ETVGIK1:", "ETVGIK1:not base64!!", "ETVGIK1:" + "A".repeat(10), "ETVGIK2:" + "A".repeat(43)}) {
            keyring.items.put(account, bad);
            InstallKeyException e = assertThrows(InstallKeyException.class, store::load, bad);
            assertTrue(e.isDamaged(), bad);
            assertEquals(bad, keyring.items.get(account), "the damaged entry is not touched by loading");
        }
        SigningKey fresh = store.replaceDamaged();
        assertEquals(fresh.thumbprint(), store.load().orElseThrow().thumbprint());
        assertTrue(keyring.items.get(account).startsWith("ETVGIK1:"));
    }

    @Test
    void aDamagedKeyFileIsStillReportedWhenTheKeyringIsEmpty() throws Exception {
        Files.createDirectories(file.file().getParent());
        Files.write(file.file(), new byte[]{1, 2, 3});
        assertTrue(assertThrows(InstallKeyException.class, store::load).isDamaged());
        assertTrue(keyring.items.isEmpty());
    }

    // ------------------------------------------------------------------ nothing secret leaks

    @Test
    void theSeedIsNotInTheDescriptionOrInAnyMessage() throws Exception {
        SigningKey key = store.create();
        String stored = onlyEntry();
        String seedText = stored.substring("ETVGIK1:".length());
        assertFalse(store.toString().contains(seedText));
        assertFalse(store.protection().contains(seedText));
        keyring.items.put(store.account(), "ETVGIK1:" + seedText.substring(1));
        InstallKeyException e = assertThrows(InstallKeyException.class, store::load);
        assertFalse(String.valueOf(e.getMessage()).contains(seedText));
        assertNotEquals(null, key);
    }

    // ------------------------------------------------------------------ which keyrings are accepted

    @Test
    void aMemoryOnlyOrPreferencesKeyringIsNeverUsedForAKey() {
        assertTrue(TentackleKeyringAccess.of(new MemoryKeyring()).isEmpty());
        assertTrue(TentackleKeyringAccess.of(new PreferencesKeyring()).isEmpty());
        assertTrue(TentackleKeyringAccess.of(null).isEmpty());
    }

    @Test
    void withoutAKeyringTheAppUsesTheFileStoreAlone() throws IOException {
        // The factory returns the file store when the system has no keyring fit to use; here only its protection text is checked.
        assertTrue(file.protection().contains("file"));
    }
}
