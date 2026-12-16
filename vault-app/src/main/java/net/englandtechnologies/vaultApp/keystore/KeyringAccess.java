package net.englandtechnologies.vaultApp.keystore;

import java.util.Optional;

/**
 * What the program needs from the operating system's secret store: keep one small secret under a name, read it back, remove it. A seam
 * so the logic around it can be tested without a real keyring, and so the one class that talks to a library is the only place that
 * library appears.
 */
public interface KeyringAccess {

    /** The keyring cannot be used right now (no service, locked and refused, a native call failed). Never carries a secret. */
    class KeyringUnavailableException extends Exception {
        private static final long serialVersionUID = 1L;

        public KeyringUnavailableException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** @return a short name for the service, for the person ("the system keyring (libsecret)") */
    String name();

    /** @return the secret stored under {@code account}, or empty. The caller wipes it. */
    Optional<char[]> load(String account) throws KeyringUnavailableException;

    /** Stores or replaces the secret under {@code account}. */
    void store(String account, String label, char[] secret) throws KeyringUnavailableException;

    /** Removes the secret under {@code account}; nothing happens if there is none. */
    void remove(String account) throws KeyringUnavailableException;
}
