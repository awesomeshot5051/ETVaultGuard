package net.englandtechnologies.vaultApp.ui;

import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.vaultApp.api.KdfRejectedException;

/**
 * The words used when a server asks for password-protection settings the program will not use.
 */
public final class KdfMessages {

    private KdfMessages() {
    }

    /** "3 passes, 64 MiB, 4 lanes". */
    public static String describe(KdfParameters p) {
        return p.iterations() + (p.iterations() == 1 ? " pass, " : " passes, ") + (p.memoryKiB() / 1024) + " MiB, "
                + p.parallelism() + (p.parallelism() == 1 ? " lane" : " lanes");
    }

    /**
     * @return what to tell the person. Nothing derived from the password was sent: the check runs first.
     */
    public static String text(KdfRejectedException e) {
        return switch (e.reason()) {
            case BELOW_FLOOR -> "The server asked for weaker password protection than this program will accept ("
                    + describe(e.offered()) + "). Nothing was sent. If this is a development server with cheap settings, "
                    + "lower the limits in config.properties. Otherwise the server may have been tampered with: do not sign in.";
            case UNKNOWN_VERSION -> "The server uses a password-protection scheme that this version of the program does not "
                    + "know. Update ETVaultGuard.";
            case WEAKER_THAN_PINNED -> "The server asked for weaker password protection (" + describe(e.offered())
                    + ") than this computer last saw for your account (" + describe(e.pinned()) + "). Nothing was sent.";
        };
    }

    /**
     * The explanation shown when the person is asked whether to accept weaker settings anyway.
     */
    public static String question(KdfRejectedException e) {
        return "Last time you signed in to this account, your password was protected with " + describe(e.pinned())
                + ". The server is now asking for " + describe(e.offered()) + ".\n\n"
                + "This can be an administrator's deliberate change. It can also be an attack: a server that makes the program "
                + "protect your password more cheaply can then guess it offline much faster.\n\n"
                + "Nothing has been sent. Accept the weaker settings only if you know why they changed.";
    }
}
