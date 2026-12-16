package net.englandtechnologies.vaultApp.keystore;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.tentackle.keyring.AbstractKeyring;
import org.tentackle.keyring.Keyring;
import org.tentackle.keyring.MemoryKeyring;
import org.tentackle.keyring.PreferencesKeyring;
import org.tentackle.keyring.SecretId;

import java.util.Optional;

/**
 * The system keyring through Tentackle: libsecret (the Secret Service of GNOME Keyring or KDE) on Linux, the Keychain on macOS and the
 * Credential Manager on Windows, all through Java's foreign function API. Only a keyring that is secure and persistent is accepted:
 * Tentackle also has a memory-only keyring and a preferences-file keyring, and neither is a place for a key.
 *
 * <p>Only the Linux and libsecret path has been run (on KDE with GNOME Keyring answering the Secret Service). The Windows and macOS
 * paths are Tentackle's, and have never been run here.</p>
 */
public final class TentackleKeyringAccess implements KeyringAccess {

    private static final Logger log = LoggerFactory.getLogger(TentackleKeyringAccess.class);
    static final String SERVICE = "net.englandtechnologies.etvaultguard";

    private final Keyring keyring;

    private TentackleKeyringAccess(Keyring keyring) {
        this.keyring = keyring;
    }

    /**
     * @return the system keyring, or empty if there is none that is fit to hold a key. Never throws: a missing native library or a
     * platform without a keyring is the ordinary "no keyring" answer.
     */
    public static Optional<KeyringAccess> system() {
        try {
            return of(Keyring.getInstance());
        } catch (Throwable e) { // LinkageError, a missing library, a security exception: all mean the same thing here
            log.info("No system keyring is available ({}).", e.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    static Optional<KeyringAccess> of(Keyring keyring) {
        if (keyring == null || keyring instanceof MemoryKeyring || keyring instanceof PreferencesKeyring) {
            return Optional.empty();
        }
        if (keyring instanceof AbstractKeyring abstractKeyring && !abstractKeyring.isAvailable()) {
            return Optional.empty();
        }
        if (!keyring.isSecure() || !keyring.isPersistent()) {
            return Optional.empty();
        }
        return Optional.of(new TentackleKeyringAccess(keyring));
    }

    @Override
    public String name() {
        return "the system keyring (" + keyring.getName() + ")";
    }

    @Override
    public Optional<char[]> load(String account) throws KeyringUnavailableException {
        try {
            return Optional.ofNullable(keyring.load(new SecretId(SERVICE, account)));
        } catch (RuntimeException | LinkageError e) {
            throw new KeyringUnavailableException("The keyring could not be read.", e);
        }
    }

    @Override
    public void store(String account, String label, char[] secret) throws KeyringUnavailableException {
        try {
            keyring.store(new SecretId(SERVICE, account), label, secret);
        } catch (RuntimeException | LinkageError e) {
            throw new KeyringUnavailableException("The keyring could not be written.", e);
        }
    }

    @Override
    public void remove(String account) throws KeyringUnavailableException {
        try {
            keyring.remove(new SecretId(SERVICE, account));
        } catch (RuntimeException | LinkageError e) {
            throw new KeyringUnavailableException("The keyring could not be changed.", e);
        }
    }
}
