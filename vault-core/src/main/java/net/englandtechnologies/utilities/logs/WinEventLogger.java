package net.englandtechnologies.utilities.logs;

import com.sun.jna.platform.win32.Advapi32;
import com.sun.jna.platform.win32.Advapi32Util;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.platform.win32.WinReg;
import net.englandtechnologies.utilities.Detectors.SYSTEM_TYPE;
import net.englandtechnologies.utilities.Detectors.SystemDetector;

/**
 * Writes application events to the Windows Event Log (Application log, source ETVaultGuard).
 *
 * <p>Registering the event source needs administrator rights the first time. If that fails,
 * the error goes to standard error and events are still attempted without registration.
 * On other operating systems every method returns immediately.</p>
 */
public class WinEventLogger {

    // Used to skip all work on non-Windows platforms
    private static final boolean IS_WINDOWS = SystemDetector.getSystemType() == SYSTEM_TYPE.WINDOWS;

    // "Application" is where most application events go
    private static final String LOG_NAME = "Application";

    // Appears as the source in Windows Event Viewer
    private static final String SOURCE = "ETVaultGuard";

    // Runs once when the class is first loaded
    static {
        if (IS_WINDOWS) {
            try {
                String keyPath = "SYSTEM\\CurrentControlSet\\Services\\EventLog\\" + LOG_NAME + "\\" + SOURCE;

                // 1. Create the event source key if it does not exist
                if (!Advapi32Util.registryKeyExists(WinReg.HKEY_LOCAL_MACHINE, keyPath)) {
                    Advapi32Util.registryCreateKey(WinReg.HKEY_LOCAL_MACHINE, keyPath);
                }

                // 2. Point at the generic message file. It maps event ids to "%1", which tells
                // Event Viewer to print the string the app sent.
                if (!Advapi32Util.registryValueExists(WinReg.HKEY_LOCAL_MACHINE, keyPath, "EventMessageFile")) {
                    Advapi32Util.registrySetExpandableStringValue(
                            WinReg.HKEY_LOCAL_MACHINE,
                            keyPath,
                            "EventMessageFile",
                            "%SystemRoot%\\Microsoft.NET\\Framework64\\v4.0.30319\\EventLogMessages.dll"
                    );
                }

                // 3. Supported types: Info=1, Warn=2, Error=4, so 7 for all three
                if (!Advapi32Util.registryValueExists(WinReg.HKEY_LOCAL_MACHINE, keyPath, "TypesSupported")) {
                    Advapi32Util.registrySetIntValue(WinReg.HKEY_LOCAL_MACHINE, keyPath, "TypesSupported", 7);
                }
            } catch (Exception e) {
                // Usually means the app is not running as Administrator. Do not crash.
                System.err.println("Failed to register Windows Event Log source (run as Admin to fix): " + e.getMessage());
            }
        }
    }

    private WinEventLogger() {
    }

    /**
     * Writes one event to the Windows Event Log.
     *
     * @param message the message text
     * @param eventId an id from {@link EventIds}
     * @param level   the severity
     */
    public static void logEvent(String message, int eventId, EventLevel level) {
        if (!IS_WINDOWS) return;

        WinNT.HANDLE h = Advapi32.INSTANCE.RegisterEventSource(null, SOURCE);
        if (h == null) {
            System.err.println("RegisterEventSource failed");
            return;
        }

        try {
            String[] messages = new String[]{message};
            boolean success = Advapi32.INSTANCE.ReportEvent(
                    h,
                    level.toWinEventType(),
                    (short) 0,      // category: none
                    eventId,
                    null,           // user SID: current user
                    (short) 1,      // number of strings
                    0,              // no binary data
                    messages,
                    null
            );
            if (!success) {
                int err = Kernel32.INSTANCE.GetLastError();
                System.err.println("ReportEvent failed: " + err);
            }
        } finally {
            // Always release the handle to avoid leaks
            Advapi32.INSTANCE.DeregisterEventSource(h);
        }
    }
}
