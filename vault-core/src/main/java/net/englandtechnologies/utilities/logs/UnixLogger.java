package net.englandtechnologies.utilities.logs;

import java.io.IOException;

/**
 * Sends messages to the Linux and macOS system journal through the {@code logger} command.
 *
 * <p>Messages appear in journalctl, gnome-logs and similar viewers under the tag
 * {@code ETVaultGuard}. Example: {@code journalctl -t ETVaultGuard}.</p>
 */
public class UnixLogger {

    private UnixLogger() {
    }

    /**
     * Writes one message to the system journal. Fire and forget: the call does not wait.
     *
     * @param message the message text
     * @param level   the severity, mapped to a syslog priority
     */
    public static void logToUnixJournal(String message, EventLevel level) {
        try {
            // INFORMATION -> user.info, WARNING -> user.warning, ERROR -> user.err
            String priority = "user.info";
            if (level == EventLevel.WARNING) priority = "user.warning";
            if (level == EventLevel.ERROR) priority = "user.err";

            // "--" ends option parsing, so a message that starts with "-" is not read as a flag.
            ProcessBuilder pb = new ProcessBuilder(
                    "logger",
                    "-t", "ETVaultGuard",
                    "-p", priority,
                    "--",
                    message
            );
            // Discard the command's own output so its pipes never fill up.
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            pb.start();
        } catch (IOException e) {
            // If even logging fails, print to standard error as a last resort.
            System.err.println("Failed to write to system journal: " + message);
        }
    }
}
