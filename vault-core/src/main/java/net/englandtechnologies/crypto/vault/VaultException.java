package net.englandtechnologies.crypto.vault;

/**
 * A vault operation failed. The {@link Kind} says why, so callers can show the right message
 * without parsing text. Messages never contain key material or file contents.
 */
public final class VaultException extends RuntimeException {

    /**
     * Why the operation failed.
     */
    public enum Kind {
        /**
         * An authentication tag did not verify. Either the key is wrong (for example a wrong
         * password) or the data was changed. An AEAD cannot tell the two apart, and neither can we.
         */
        AUTHENTICATION_FAILED,
        /**
         * The data is written in a format, slot type or slot flag this client does not support.
         * The user probably needs a newer client. Nothing is guessed.
         */
        UNSUPPORTED,
        /**
         * The data is not in the expected shape (bad magic, impossible lengths, truncated header).
         */
        MALFORMED
    }

    private static final long serialVersionUID = 1L;

    private final Kind kind;

    public VaultException(Kind kind, String message) {
        super(message);
        this.kind = kind;
    }

    public VaultException(Kind kind, String message, Throwable cause) {
        super(message, cause);
        this.kind = kind;
    }

    /**
     * @return why this failed
     */
    public Kind kind() {
        return kind;
    }
}
