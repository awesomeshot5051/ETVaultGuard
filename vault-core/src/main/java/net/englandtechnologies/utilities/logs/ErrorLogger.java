package net.englandtechnologies.utilities.logs;

import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Random;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Writes errors with full stack traces to the error log file.
 *
 * <p>This class has no UI. Showing an error dialog is the job of the application module,
 * which can call {@link #userMessage(Throwable)} to get safe text for the user.</p>
 *
 * <p>The file is {@code ~/EnglandTechnologies/ETVaultGuard/logs/error.log}. Rolling and format
 * are configured in {@code logback.xml}.</p>
 */
public final class ErrorLogger {

    // Directory where error logs are stored
    private static final String LOG_DIR = System.getProperty("user.home") + File.separator
            + "EnglandTechnologies" + File.separator + "ETVaultGuard" + File.separator + "logs";

    private static final String ERROR_LOG_FILENAME = "error.log";

    private static final Path ERROR_LOG_PATH = Paths.get(LOG_DIR, ERROR_LOG_FILENAME);

    // Makes sure the log directory is created only once
    private static final AtomicBoolean initialized = new AtomicBoolean(false);

    private static final Random RANDOM = new Random();

    private final org.slf4j.Logger slf4jLogger = LoggerFactory.getLogger("errorLogger");

    // Remarks picked at random to add personality to the error log
    private static final String[] REMARKS = {
            "Whoops my bad. \nIt seems I made a mistake in my code. \nOr something else happened. \nEh, either way, here's what happened",
            "Oh no! Something went wrong. \nHere's the scoop on the error:",
            "Yikes! An error occurred. \nLet's see what went wrong:",
            "Oops! Looks like I tripped over a bug. \nHere's the error report:",
            "Well, this is embarrassing. \nAn error happened. \nHere's the details:",
            "You should have seen the other guy!\nHere's the play-by-play:",
            "Houston, we have a problem. \nError details below:",
            "Unexpected plot twist! \nHere's what the error looks like:",
            "That wasn't supposed to happen... \nError details:",
            "Computer says no. \nSpecifically, it says:"
    };

    public ErrorLogger() {
        initialize();
    }

    /**
     * Creates the log directory once. Safe to call repeatedly from any thread.
     */
    public void initialize() {
        if (initialized.compareAndSet(false, true)) {
            try {
                Files.createDirectories(Paths.get(LOG_DIR));
            } catch (IOException e) {
                // Logback creates the directory itself when it opens the file, so this is not fatal.
                System.err.println("Could not create log directory: " + e.getMessage());
            }
        }
    }

    /**
     * Logs a throwable, with its stack trace, to the error log.
     *
     * @param throwable the error to record
     */
    public void logError(Throwable throwable) {
        initialize();
        String remark = REMARKS[RANDOM.nextInt(REMARKS.length)];
        // Logback writes the stack trace because the last argument is a Throwable.
        slf4jLogger.error("#### ERROR ####\n{}", remark, throwable);
    }

    /**
     * Logs a throwable without any user-facing output. Same as {@link #logError(Throwable)}.
     *
     * @param throwable the error to record
     */
    public void silentlyHandle(Throwable throwable) {
        logError(throwable);
    }

    /**
     * Returns the path to the error log file.
     *
     * @return the error log path
     */
    public Path getErrorLogPath() {
        initialize();
        return ERROR_LOG_PATH;
    }

    /**
     * Returns the path to the error log file without creating an instance.
     *
     * @return the error log path
     */
    public static Path getErrorLoggerPath() {
        return ERROR_LOG_PATH;
    }

    /**
     * Builds text that is safe to show to a user for a given error.
     *
     * @param throwable the error
     * @return the sanitized message, or a generic message if nothing safe is left
     */
    public static String userMessage(Throwable throwable) {
        String text = sanitize(throwable == null ? null : throwable.getMessage());
        return text.trim().isEmpty() ? "An unexpected error occurred." : text;
    }

    /**
     * Removes connection strings, SQL, names and key material from text before it is shown.
     *
     * @param text the raw text, may be null
     * @return the redacted text, never null
     */
    public static String sanitize(String text) {
        if (text == null) return "";
        return text
                // JDBC URLs and database connection strings
                .replaceAll("jdbc:[^\\s]+", "[REDACTED_JDBC_URL]")
                // Connection string parameters
                .replaceAll("(?i)database\\s*=[^;\\s]+", "Database=[REDACTED]")
                .replaceAll("(?i)user\\s*=[^;\\s]+", "user=[REDACTED]")
                .replaceAll("(?i)password\\s*=[^;\\s]+", "password=[REDACTED]")
                .replaceAll("(?i)server\\s*=[^;\\s]+", "server=[REDACTED]")
                // Complete SQL statements
                .replaceAll("(?i)(select|insert|update|delete|drop|create|alter|call)\\s+[^;\\n]+", "[REDACTED_SQL_STATEMENT]")
                // Table, schema and procedure names
                .replaceAll("(?i)(from|into|table|schema|procedure)\\s+[a-zA-Z0-9_]+", "$1 [REDACTED_NAME]")
                // Cryptographic material: hashes, salts, keys, tokens, secrets, signatures
                .replaceAll("(?i)(hash|salt|key|token|secret|signature)[^\\n]+", "$1=[REDACTED]")
                // Long base64-like sequences
                .replaceAll("([A-Za-z0-9+/]{20,}={0,2})", "[REDACTED_B64_DATA]")
                // Collapse repeated blanks
                .replaceAll("[\\t ]{2,}", " ");
    }
}
