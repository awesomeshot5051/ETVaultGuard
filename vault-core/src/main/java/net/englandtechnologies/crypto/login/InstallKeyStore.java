package net.englandtechnologies.crypto.login;

import java.util.Optional;

/**
 * Where this installation's DPoP key lives (docs/LOGIN_V2_PLAN.md section 6.4). The protocol sees only the thumbprint and
 * signatures, so a keyring or device-secret implementation can replace the file implementation later without a protocol
 * change.
 *
 * <p>What a store protects: a stolen session token is useless without this key. What it does not protect: malware running
 * as the user, or a copy of the user's files, can use or copy the key. See {@link FileInstallKeyStore}.</p>
 */
public interface InstallKeyStore {

    /** Why a key could not be loaded or created. The message never contains key material or the file's content. */
    class InstallKeyException extends Exception {
        private static final long serialVersionUID = 1L;
        private final boolean damaged;

        public InstallKeyException(String message, boolean damaged, Throwable cause) {
            super(message, cause);
            this.damaged = damaged;
        }

        /** True if a key file exists but cannot be used (wrong size, wrong header, permissions that cannot be fixed). */
        public boolean isDamaged() {
            return damaged;
        }
    }

    /**
     * @return a short phrase for where the key is kept, shown to the person ("a file in the program's data folder", "the system
     * keyring"). Never says anything about the key itself.
     */
    default String protection() {
        return "a file in the program's data folder";
    }

    /**
     * @return the stored key, or empty if there is none
     * @throws InstallKeyException if a key exists but is damaged, or the store cannot be read
     */
    Optional<SigningKey> load() throws InstallKeyException;

    /**
     * Creates and stores a new key. Refuses if one already exists, so a key is never replaced by accident.
     *
     * @throws InstallKeyException if a key exists or the store cannot be written
     */
    SigningKey create() throws InstallKeyException;

    /**
     * Replaces a damaged key with a new one. The caller must have told the user first: a session bound to the old key can
     * no longer be used, so the user signs in again. The login key comes from the password, not from this key, so no
     * account is locked out.
     */
    SigningKey replaceDamaged() throws InstallKeyException;
}
