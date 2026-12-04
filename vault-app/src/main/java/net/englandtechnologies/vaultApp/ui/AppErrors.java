package net.englandtechnologies.vaultApp.ui;

import javafx.application.Platform;
import net.englandtechnologies.utilities.logs.ErrorLogger;

/**
 * Error reporting for screens: write to the error log and, when asked, tell the user. Stands in
 * for the original project's {@code Main.getErrorLogger()}.
 */
public final class AppErrors {

    private static final ErrorLogger LOGGER = new ErrorLogger();

    private AppErrors() {
    }

    public static void logError(Throwable error) {
        LOGGER.logError(error);
    }

    /**
     * Logs the error and shows the message to the user.
     */
    public static void handleException(String message, Throwable error) {
        LOGGER.logError(error);
        Platform.runLater(() -> Alerts.error(null, "Error", message));
    }
}
