package net.englandtechnologies.vaultApp.api;

/**
 * A failed API call, classified so the UI can pick a message without parsing text.
 * The message never contains secrets and is safe to log.
 */
public class ApiException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /**
     * What went wrong.
     */
    public enum Kind {
        /** The server asked for password-protection settings the client will not accept (see {@link KdfRejectedException}). */
        KDF_REJECTED,
        /** 401 invalid_credentials: unknown user, wrong password, disabled or locked (deliberately the same). */
        INVALID_CREDENTIALS,
        /** 401 invalid_session: the token is missing, wrong, expired or revoked. */
        INVALID_SESSION,
        /** 403 forbidden: signed in, but not allowed to do this. */
        FORBIDDEN,
        /** 409 username_taken. */
        USERNAME_TAKEN,
        /** 404 or 405: the server does not know this request. Usually the server is older than this app. */
        UNSUPPORTED,
        /** 403 registration_closed: self-registration is switched off (or full). */
        REGISTRATION_CLOSED,
        /** 409 email_taken: another account uses that email address. */
        EMAIL_TAKEN,
        /** 409 template_exists: a permission set with that name exists, or the name is reserved. */
        TEMPLATE_EXISTS,
        /** 409 permission_exists: a permission with that name exists. */
        PERMISSION_EXISTS,
        /** 409 vault_conflict: the vault key slots changed on the server since they were read (another computer, or a stale copy). */
        VAULT_CONFLICT,
        /** 400 vault_slot_required: the account has a vault and the request did not carry the new key slot. */
        VAULT_SLOT_REQUIRED,
        /** 429: too many requests. See {@link #retryAfterSeconds()}. */
        RATE_LIMITED,
        /** 5xx: the server or its database is unavailable. */
        SERVER_UNAVAILABLE,
        /** 400: the server rejected the request as malformed (for example invalid username characters). */
        BAD_REQUEST,
        /** The connection failed or timed out. */
        TRANSPORT,
        /** The server certificate was not accepted. */
        TLS,
        /** 403 binding_required: the server only accepts sessions tied to this computer's key, and this one has none. */
        BINDING_REQUIRED,
        /** The server rejected the request's proof and this computer's clock is off from the server's by more than the proof allows. */
        CLOCK_SKEW,
        /** The server rejected the request's proof for a reason that is not the clock. Never retried silently. */
        BINDING_REJECTED,
        /** The server's own name in its answer is not the host of the configured server address. Nothing was signed. */
        SERVER_ID_MISMATCH,
        /** The account has signed in with the v2 login before, and the server now offers only the old one. Nothing was sent. */
        SCHEME_DOWNGRADE,
        /** The saved record of which accounts use the v2 login is unreadable: the old login is refused everywhere until the person resets it. */
        SCHEME_PINS_DAMAGED,
        /** The saved record of the password-protection settings each account had is unreadable: sign-in and password changes are refused until the person resets it. */
        KDF_PINS_DAMAGED,
        /** 401 use_dpop_nonce. Handled inside the client by one retry; it only reaches a caller if the retry failed too. */
        USE_DPOP_NONCE,
        /** The server answered, but not in the way the contract says (or sent unsafe parameters). */
        PROTOCOL
    }

    private final Kind kind;
    private final long retryAfterSeconds;

    public ApiException(Kind kind, String message) {
        this(kind, message, 0, null);
    }

    public ApiException(Kind kind, String message, Throwable cause) {
        this(kind, message, 0, cause);
    }

    public ApiException(Kind kind, String message, long retryAfterSeconds, Throwable cause) {
        super(message, cause);
        this.kind = kind;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public Kind kind() {
        return kind;
    }

    /**
     * @return seconds to wait before retrying, only meaningful for {@link Kind#RATE_LIMITED}
     */
    public long retryAfterSeconds() {
        return retryAfterSeconds;
    }
}
