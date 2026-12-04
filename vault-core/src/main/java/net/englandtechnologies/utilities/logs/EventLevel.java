package net.englandtechnologies.utilities.logs;

import com.sun.jna.platform.win32.WinNT;

/**
 * Severity of a pre-setup log event.
 *
 * <p>Used by {@link SafeLogger}, which writes to the Windows Event Log or the Linux and
 * macOS system journal before the file logger (logback) is available.</p>
 */
public enum EventLevel {
    // Normal operation information, successful completions, etc.
    INFORMATION,
    // A problem occurred during operation
    ERROR,
    // A potential issue that does not prevent operation
    WARNING;

    /**
     * Maps this level to the matching Windows Event Log type constant.
     *
     * @return the Windows event type for this level
     */
    public short toWinEventType() {
        return switch (this) {
            case INFORMATION -> WinNT.EVENTLOG_INFORMATION_TYPE;
            case WARNING -> WinNT.EVENTLOG_WARNING_TYPE;
            case ERROR -> WinNT.EVENTLOG_ERROR_TYPE;
        };
    }
}
