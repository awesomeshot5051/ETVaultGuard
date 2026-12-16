package net.englandtechnologies.vaultApp.ui;

import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.api.ApiException;

import java.util.concurrent.CompletionException;

/**
 * User-facing text for failed account operations. Details go to the log, never to the screen.
 */
public final class Messages {

    private Messages() {
    }

    public static Throwable unwrap(Throwable error) {
        return error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
    }

    public static String forAccountError(Throwable error) {
        Throwable cause = unwrap(error);
        if (!(cause instanceof ApiException api)) {
            logger.getLogger().severe("Account operation failed unexpectedly.", cause);
            return "Something went wrong. See the log for details.";
        }
        logger.getLogger().info("Account operation failed: " + api.kind() + " (" + api.getMessage() + ")");
        return switch (api.kind()) {
            case UNSUPPORTED -> "The server does not support this yet. Update the API server to the same version as this app.";
            case REGISTRATION_CLOSED -> "Registration is closed on this server.";
            case TEMPLATE_EXISTS -> "A permission set with that name already exists (or the name is reserved).";
            case PERMISSION_EXISTS -> "A permission with that name already exists.";
            case USERNAME_TAKEN -> "That username is already taken.";
            case EMAIL_TAKEN -> "That email address is already used by another account.";
            case FORBIDDEN -> "You are not allowed to do that.";
            case INVALID_SESSION -> "Your session is no longer valid. Please sign in again.";
            case BAD_REQUEST -> "The server rejected the details. Check the username (3 to 64 letters, digits or . _ - @ +) and the email address.";
            case RATE_LIMITED -> "Too many requests. Try again in " + api.retryAfterSeconds() + " seconds.";
            case SERVER_UNAVAILABLE, TRANSPORT -> "The server is unavailable. Check your connection and try again.";
            case TLS -> "The server's security certificate could not be verified.";
            case KDF_REJECTED -> api instanceof net.englandtechnologies.vaultApp.api.KdfRejectedException k
                    ? KdfMessages.text(k) : "The server asked for password protection that is not safe.";
            case VAULT_CONFLICT, VAULT_SLOT_REQUIRED -> "The vault was changed on another computer while you were doing this. Close and reopen the vault, then try again.";
            case INVALID_CREDENTIALS -> "The password or code was not accepted.";
            case CLOCK_SKEW -> api.getMessage();
            case BINDING_REQUIRED -> "This server only accepts sign-ins tied to this computer's key, and no key could be used. Sign in again after the key problem is fixed.";
            case BINDING_REJECTED -> "The server did not accept this computer's proof for the request. Sign in again. If it keeps happening, check the server address.";
            case SERVER_ID_MISMATCH -> "The server named itself differently from the address this program is set to use, so nothing was sent. Check the server address.";
            case SCHEME_PINS_DAMAGED -> "The program's record of which accounts use the newer sign-in is damaged, so for your safety it will not use the old sign-in. Sign in again to reset it.";
            case KDF_PINS_DAMAGED -> "The program's record of how your passwords were protected is damaged, so for your safety it will not continue. Sign out and sign in again to reset it.";
            case SCHEME_DOWNGRADE -> "This account has signed in with the newer sign-in method, and the server now offers only the old one. For your safety the program will not use it. Contact your administrator.";
            case PROTOCOL, USE_DPOP_NONCE -> "The server sent an unexpected response.";
        };
    }
}
