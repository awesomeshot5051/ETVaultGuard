package net.englandtechnologies.utilities.logs;

import net.englandtechnologies.utilities.Detectors.SYSTEM_TYPE;
import net.englandtechnologies.utilities.Detectors.SystemDetector;

/**
 * Pre-setup logging that works before logback and JavaFX exist.
 *
 * <p>On Windows the message goes to the Application event log, on Linux and macOS to the
 * system journal through the {@code logger} command, and on any other system to standard
 * output. Logging must never crash the application, so every failure is swallowed.</p>
 *
 * <p>Never pass passwords, auth values, tokens or other secrets to this class.</p>
 */
public class SafeLogger {

    private SafeLogger() {
    }

    /**
     * Writes a message to the platform log.
     *
     * @param message the message text
     * @param eventId an id from {@link EventIds}, used for filtering and grouping on Windows
     * @param level   the severity
     */
    public static void safeLog(String message, int eventId, EventLevel level) {
        try {
            SYSTEM_TYPE os = SystemDetector.getSystemType();
            if (os == SYSTEM_TYPE.WINDOWS) {
                WinEventLogger.logEvent(message, eventId, level);
            } else if (os == SYSTEM_TYPE.LINUX || os == SYSTEM_TYPE.MACOS) {
                UnixLogger.logToUnixJournal(message, level);
            } else {
                System.out.println(message);
            }
        } catch (Throwable t) {
            System.err.println("Pre-setup logging failed: " + message);
        }
    }
}
