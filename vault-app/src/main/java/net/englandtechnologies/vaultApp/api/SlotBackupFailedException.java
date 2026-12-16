package net.englandtechnologies.vaultApp.api;

/**
 * The dated copy of the old key slots, which must exist before the server's slots are replaced, could not be made. Nothing was changed.
 */
public final class SlotBackupFailedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public SlotBackupFailedException(Throwable cause) {
        super("A copy of the old key slots could not be saved, so nothing was changed.", cause);
    }
}
