package net.englandtechnologies.utilities.logs;

/**
 * Event ids for pre-setup logging, kept in one place instead of scattered magic numbers.
 *
 * <p>The numbers match the old application where the meaning is the same, so existing
 * Event Viewer filters keep working. 1xx are informational, 5xx are warnings and errors.</p>
 */
public final class EventIds {

    // Informational
    public static final int OS_DETECTED = 100;
    public static final int STARTUP_INITIATED = 103;
    public static final int CONFIG_DEFAULT_LOADING = 104;
    public static final int CONFIG_OVERRIDE_ACTIVE = 105;
    public static final int CONFIG_DEFAULT_MODE = 106;
    public static final int CONFIG_LOADED = 109;
    public static final int APP_LAUNCHING = 110;

    // Warnings and errors
    public static final int CONFIG_DEFAULT_MISSING = 510;
    public static final int LAUNCHER_FATAL = 512;
    public static final int CONFIG_INVALID = 513;

    private EventIds() {
    }
}
