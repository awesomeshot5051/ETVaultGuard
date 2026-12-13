package net.englandtechnologies.vaultApp.vault;

/**
 * A rule of the vault's tree was broken, or the store cannot be used right now. The message is written for the
 * person, never contains key material, and is safe to show.
 */
public final class StoreException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public enum Kind {
        /** The name is empty, too long, or has characters that cannot be in a name. */
        INVALID_NAME,
        /** Another item in that folder already has the name. */
        NAME_TAKEN,
        /** The item (or the folder it should go in) is gone. */
        NOT_FOUND,
        /** The target is not a folder. */
        NOT_A_FOLDER,
        /** A folder cannot be moved into itself or into something inside itself. */
        CYCLE,
        /** The item is in the trash, where it cannot be changed. */
        IN_TRASH,
        /** The vault is open in another window or program. */
        LOCKED,
        /** Both copies of the folder index are unreadable. */
        INDEX_DAMAGED,
        /** The vault has too many items. */
        TOO_MANY,
        /** The content was replaced by someone else since the caller read it (a save would overwrite a newer version). */
        CONFLICT,
        /** The file is too large for this use. */
        TOO_LARGE
    }

    private final Kind kind;

    public StoreException(Kind kind, String message) {
        super(message, null, false, false);
        this.kind = kind;
    }

    public StoreException(Kind kind, String message, Throwable cause) {
        super(message, cause);
        this.kind = kind;
    }

    public Kind kind() {
        return kind;
    }
}
