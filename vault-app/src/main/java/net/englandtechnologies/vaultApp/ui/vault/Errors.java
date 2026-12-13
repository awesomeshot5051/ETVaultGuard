package net.englandtechnologies.vaultApp.ui.vault;

import net.englandtechnologies.crypto.vault.FileCrypto;
import net.englandtechnologies.crypto.vault.VaultException;
import net.englandtechnologies.vaultApp.api.ApiException;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.vault.StoreException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;

/**
 * The words the vault window uses for things that went wrong. Details go to the log, never to the screen.
 */
final class Errors {

    private static final Logger log = LoggerFactory.getLogger(Errors.class);

    private Errors() {
    }

    static String message(Throwable error) {
        Throwable cause = Messages.unwrap(error);
        if (cause instanceof StoreException store) {
            return store.getMessage();
        }
        if (cause instanceof FileCrypto.TooLargeException) {
            return "This file is too large for that. Use Open in System App instead.";
        }
        if (cause instanceof VaultException vault) {
            return switch (vault.kind()) {
                case AUTHENTICATION_FAILED -> "The file is damaged or was changed, so it was not opened.";
                case UNSUPPORTED -> "This needs a newer version of the program.";
                case MALFORMED -> "This is not a vault file, or it is damaged.";
            };
        }
        if (cause instanceof NoSuchFileException) {
            return "A file is missing.";
        }
        if (cause instanceof AccessDeniedException) {
            return "Access was denied.";
        }
        if (cause instanceof ApiException) {
            return Messages.forAccountError(cause);
        }
        if (cause instanceof IllegalArgumentException illegal && illegal.getMessage() != null) {
            return illegal.getMessage();
        }
        log.warn("A vault operation failed: {}", cause.toString());
        return "Something went wrong. See the log for details.";
    }
}
