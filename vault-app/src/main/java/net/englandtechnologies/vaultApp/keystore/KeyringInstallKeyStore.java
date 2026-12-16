package net.englandtechnologies.vaultApp.keystore;

import net.englandtechnologies.crypto.login.FileInstallKeyStore;
import net.englandtechnologies.crypto.login.InstallKeyStore;
import net.englandtechnologies.crypto.login.SigningKey;
import net.englandtechnologies.vaultApp.keystore.KeyringAccess.KeyringUnavailableException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;

/**
 * Keeps the install key in the operating system's keyring instead of in a file, and falls back to the file when the keyring cannot be
 * used. Which of the two is in use is always visible ({@link #protection()}), and is never changed silently in a way that hides it.
 *
 * <p><b>What this protects, and what it does not.</b> A key in the keyring is not in a file that a backup, a disk image or another
 * person's account can copy, and a keyring is normally locked until the person logs in. It does <b>not</b> stop malware running as
 * the person from asking the keyring for it: on the Linux Secret Service, any program in the person's session can read an unlocked
 * item. The key is also not "non-exportable": it is a seed that the program reads into memory to sign. A hardware-backed key would
 * be, and is not built.</p>
 *
 * <p><b>Order of events.</b></p>
 * <ul>
 * <li>The keyring is asked first. A key there is used.</li>
 * <li>With nothing in the keyring and a key in the file (the way every earlier version kept it), the key is <b>moved</b>: written to
 * the keyring, read back and compared, and only then is the file overwritten and removed. If anything fails before the comparison
 * succeeds, the file is left as it was and keeps being used.</li>
 * <li>With nothing anywhere, a new key is made in the keyring. If the keyring cannot be written, it is made in the file.</li>
 * <li>If the keyring cannot be used at all (no service, a native error), the file store does the work and says so.</li>
 * <li>A key in both places that is the same key: the file is removed. Different keys: the keyring wins and the file is left alone.</li>
 * </ul>
 *
 * <p>A keyring entry that is not a key (wrong shape) is reported as damaged and left as it is until the person agrees to replace it.
 * The secret is never logged and never in a message.</p>
 */
public final class KeyringInstallKeyStore implements InstallKeyStore {

    private static final Logger log = LoggerFactory.getLogger(KeyringInstallKeyStore.class);
    private static final String PREFIX = "ETVGIK1:";
    private static final String LABEL = "ETVaultGuard install key";
    private static final int SEED_BYTES = 32;

    private final KeyringAccess keyring;
    private final FileInstallKeyStore file;
    private final String account;
    private final SecureRandom random = new SecureRandom();
    private boolean usingKeyring;

    /**
     * @param keyring the system keyring
     * @param file    the file store that was used before, and that is used when the keyring cannot be
     */
    public KeyringInstallKeyStore(KeyringAccess keyring, FileInstallKeyStore file) {
        this.keyring = keyring;
        this.file = file;
        this.account = accountFor(file);
        this.usingKeyring = true;
    }

    /** One entry per data folder, so two installations on one computer never share or overwrite each other's key. */
    static String accountFor(FileInstallKeyStore file) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(file.file().toString().getBytes(StandardCharsets.UTF_8));
            return "install-key-" + java.util.HexFormat.of().formatHex(digest, 0, 8);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    String account() {
        return account;
    }

    @Override
    public synchronized String protection() {
        return usingKeyring ? keyring.name() : "a file in the program's data folder (the system keyring could not be used)";
    }

    /** @return true if the key is in the keyring, false if the file is being used */
    public synchronized boolean usesKeyring() {
        return usingKeyring;
    }

    // ------------------------------------------------------------------ load

    @Override
    public synchronized Optional<SigningKey> load() throws InstallKeyException {
        Optional<byte[]> inKeyring;
        try {
            inKeyring = readSeed();
        } catch (KeyringUnavailableException e) {
            return fallToFile("read", e);
        }
        if (inKeyring.isPresent()) {
            usingKeyring = true;
            byte[] seed = inKeyring.get();
            try {
                removeFileIfSame(seed);
                return Optional.of(SigningKey.fromSeed(seed));
            } finally {
                Arrays.fill(seed, (byte) 0);
            }
        }
        // Nothing in the keyring. A key in the file is moved there.
        Optional<byte[]> fromFile = file.loadSeed();
        if (fromFile.isEmpty()) {
            usingKeyring = true;
            return Optional.empty();
        }
        byte[] seed = fromFile.get();
        try {
            usingKeyring = moveToKeyring(seed);
            return Optional.of(SigningKey.fromSeed(seed));
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * Writes the seed to the keyring, reads it back and compares, and only then removes the file.
     *
     * @return true if the key now lives in the keyring (the file is gone or could not be removed), false if it stays in the file
     */
    private boolean moveToKeyring(byte[] seed) {
        try {
            if (!storeAndVerify(seed)) {
                log.warn("The install key could not be verified in the keyring, so it stays in its file.");
                tryRemoveEntry();
                return false;
            }
        } catch (KeyringUnavailableException e) {
            log.warn("The install key could not be moved to the keyring ({}), so it stays in its file.", e.getMessage());
            return false;
        }
        if (!file.deleteFile()) {
            log.warn("The install key is in the keyring now, but its old file could not be removed.");
        } else {
            log.info("The install key was moved from its file to {}.", keyring.name());
        }
        return true;
    }

    private void removeFileIfSame(byte[] keyringSeed) {
        try {
            Optional<byte[]> fileSeed = file.loadSeed();
            if (fileSeed.isPresent()) {
                try {
                    if (MessageDigest.isEqual(fileSeed.get(), keyringSeed)) {
                        file.deleteFile();
                    } else {
                        log.warn("A different install key file exists next to the keyring entry. The keyring entry is used and the file is left alone.");
                    }
                } finally {
                    Arrays.fill(fileSeed.get(), (byte) 0);
                }
            }
        } catch (InstallKeyException e) {
            // A damaged leftover file is not this store's business while the keyring has the key.
        }
    }

    // ------------------------------------------------------------------ create and replace

    @Override
    public synchronized SigningKey create() throws InstallKeyException {
        Optional<byte[]> existing;
        try {
            existing = readSeed();
        } catch (KeyringUnavailableException e) {
            return fileCreate(e);
        }
        if (existing.isPresent()) {
            Arrays.fill(existing.get(), (byte) 0);
            throw new InstallKeyException("An install key already exists.", false, null);
        }
        byte[] seed = new byte[SEED_BYTES];
        random.nextBytes(seed);
        try {
            if (!storeAndVerify(seed)) {
                tryRemoveEntry();
                return fileCreate(null);
            }
            usingKeyring = true;
            return SigningKey.fromSeed(seed);
        } catch (KeyringUnavailableException e) {
            return fileCreate(e);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    @Override
    public synchronized SigningKey replaceDamaged() throws InstallKeyException {
        if (!usingKeyring) {
            return file.replaceDamaged();
        }
        byte[] seed = new byte[SEED_BYTES];
        random.nextBytes(seed);
        try {
            if (!storeAndVerify(seed)) {
                throw new InstallKeyException("The install key could not be stored safely.", false, null);
            }
            return SigningKey.fromSeed(seed);
        } catch (KeyringUnavailableException e) {
            throw new InstallKeyException("The install key could not be stored safely.", false, null);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    // ------------------------------------------------------------------ the keyring entry

    private Optional<SigningKey> fallToFile(String what, KeyringUnavailableException cause) throws InstallKeyException {
        log.warn("The keyring could not be {} ({}), so the key file is used.", what, cause.getMessage());
        usingKeyring = false;
        return file.load();
    }

    private SigningKey fileCreate(KeyringUnavailableException cause) throws InstallKeyException {
        log.warn("The install key could not be stored in the keyring{}, so a key file is used.", cause == null ? "" : " (" + cause.getMessage() + ")");
        usingKeyring = false;
        return file.create();
    }

    /** @return the seed in the keyring entry, or empty if there is none. @throws InstallKeyException (damaged) if the entry is not a key */
    private Optional<byte[]> readSeed() throws KeyringUnavailableException, InstallKeyException {
        Optional<char[]> stored = keyring.load(account);
        if (stored.isEmpty()) {
            return Optional.empty();
        }
        char[] text = stored.get();
        try {
            return Optional.of(decode(text));
        } finally {
            Arrays.fill(text, '\0');
        }
    }

    private boolean storeAndVerify(byte[] seed) throws KeyringUnavailableException {
        char[] text = encode(seed);
        try {
            keyring.store(account, LABEL, text);
        } finally {
            Arrays.fill(text, '\0');
        }
        Optional<char[]> back = keyring.load(account);
        if (back.isEmpty()) {
            return false;
        }
        char[] readBack = back.get();
        try {
            byte[] decoded = tryDecode(readBack);
            try {
                return decoded != null && MessageDigest.isEqual(decoded, seed);
            } finally {
                if (decoded != null) {
                    Arrays.fill(decoded, (byte) 0);
                }
            }
        } finally {
            Arrays.fill(readBack, '\0');
        }
    }

    private void tryRemoveEntry() {
        try {
            keyring.remove(account);
        } catch (KeyringUnavailableException ignored) {
            // Nothing more can be done.
        }
    }

    /** The text form held by the keyring: {@code ETVGIK1:} and the seed in base64url. Built without a String, so it can be wiped. */
    static char[] encode(byte[] seed) {
        byte[] b64 = Base64.getUrlEncoder().withoutPadding().encode(seed);
        char[] text = new char[PREFIX.length() + b64.length];
        for (int i = 0; i < PREFIX.length(); i++) {
            text[i] = PREFIX.charAt(i);
        }
        for (int i = 0; i < b64.length; i++) {
            text[PREFIX.length() + i] = (char) b64[i];
        }
        Arrays.fill(b64, (byte) 0);
        return text;
    }

    private static byte[] decode(char[] text) throws InstallKeyException {
        byte[] seed = tryDecode(text);
        if (seed == null) {
            throw new InstallKeyException("The install key in the keyring is damaged.", true, null);
        }
        return seed;
    }

    private static byte[] tryDecode(char[] text) {
        if (text.length <= PREFIX.length()) {
            return null;
        }
        for (int i = 0; i < PREFIX.length(); i++) {
            if (text[i] != PREFIX.charAt(i)) {
                return null;
            }
        }
        byte[] ascii = new byte[text.length - PREFIX.length()];
        try {
            for (int i = 0; i < ascii.length; i++) {
                char c = text[PREFIX.length() + i];
                if (c > 127) {
                    return null;
                }
                ascii[i] = (byte) c;
            }
            byte[] seed = Base64.getUrlDecoder().decode(ascii);
            if (seed.length != SEED_BYTES) {
                Arrays.fill(seed, (byte) 0);
                return null;
            }
            return seed;
        } catch (IllegalArgumentException e) {
            return null;
        } finally {
            Arrays.fill(ascii, (byte) 0);
        }
    }

    @Override
    public String toString() {
        return "KeyringInstallKeyStore[" + (usingKeyring ? "keyring" : "file") + "]";
    }
}
