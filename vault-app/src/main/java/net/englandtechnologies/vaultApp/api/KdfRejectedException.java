package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.KdfPolicy;

/**
 * A server asked for password-protection settings that the client will not use. It is raised before any key is derived, so
 * nothing derived from the password has been sent anywhere.
 */
public final class KdfRejectedException extends ApiException {

    private static final long serialVersionUID = 1L;

    /** Why. */
    public enum Reason {
        /** Fewer passes or less memory than the client's floor. There is no override: change the client's configuration. */
        BELOW_FLOOR,
        /** A parameter-set version this client does not know. The program needs updating. */
        UNKNOWN_VERSION,
        /** Weaker than this computer last saw for this account. The person may accept it on purpose. */
        WEAKER_THAN_PINNED
    }

    private final Reason reason;
    private final transient KdfParameters pinned;
    private final transient KdfParameters offered;
    private final int offeredVersion;
    private final String username;

    KdfRejectedException(Reason reason, String username, KdfParameters pinned, KdfParameters offered, int offeredVersion) {
        super(Kind.KDF_REJECTED, "The server asked for weaker password protection than is safe (" + reason + ").");
        this.reason = reason;
        this.username = username;
        this.pinned = pinned;
        this.offered = offered;
        this.offeredVersion = offeredVersion;
    }

    static Reason from(KdfPolicy.Reason reason) {
        return reason == KdfPolicy.Reason.UNKNOWN_VERSION ? Reason.UNKNOWN_VERSION : Reason.BELOW_FLOOR;
    }

    public Reason reason() {
        return reason;
    }

    /** @return the settings this computer saw last for the account, or null */
    public KdfParameters pinned() {
        return pinned;
    }

    /** @return the settings the server offered */
    public KdfParameters offered() {
        return offered;
    }

    public int offeredVersion() {
        return offeredVersion;
    }

    /** @return the account name the settings were offered for (as typed), or null */
    public String username() {
        return username;
    }
}
