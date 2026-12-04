package net.englandtechnologies.utilities.logs;

import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.logging.Level;

/**
 * Centralized logging utility with file-based output and custom formatting.
 *
 * <p>This class provides the main application-wide logging functionality for ETVaultGuard.
 * It writes logs to a file in the user's home directory and includes custom formatting
 * with symbolic prefixes for visual clarity. It is powered by SLF4J and Logback.</p>
 *
 * <p>Key features:</p>
 * <ul>
 * <li>File-based logging - writes to ~/EnglandTechnologies/ETVaultGuard/logs/log.txt</li>
 * <li>Append mode - preserves existing logs between application restarts</li>
 * <li>Custom formatting - handled automatically via logback.xml</li>
 * <li>Visual symbols - uses Unicode symbols (info for information, warning sign for warnings)</li>
 * <li>Thread-safe - uses SLF4J and Logback infrastructure</li>
 * <li>Log rotation - handled automatically via logback.xml</li>
 * </ul>
 *
 * <p>Usage examples:</p>
 * <ul>
 * <li><strong>Log info:</strong> logger.getLogger().info("Application started")</li>
 * <li><strong>Log warning:</strong> logger.getLogger().warning("Connection slow")</li>
 * <li><strong>Log error:</strong> logger.getLogger().severe("Failed to connect")</li>
 * <li><strong>Log error with exception:</strong> logger.getLogger().severe("Failed to connect", exception)</li>
 * </ul>
 *
 * <p>Never log passwords, auth values, tokens or full request bodies.</p>
 *
 * @author England Technologies
 * @version 6.0
 * @since 1.0
 */
public class logger {
    // Path to the log file - located in user's home directory under ETVaultGuard logs
    public static final Path LOG_FILE_PATH = Paths.get(
            System.getProperty("user.home"), "EnglandTechnologies", "ETVaultGuard", "logs", "log.txt"
    );

    // Static logger instance - shared across the application for consistent logging
    private static final logger instance = new logger();

    // The actual SLF4J logger doing the heavy lifting
    private final org.slf4j.Logger slf4jLogger;

    /**
     * Private constructor to initialize the SLF4J wrapper.
     */
    private logger() {
        this.slf4jLogger = LoggerFactory.getLogger("logger");
    }

    /**
     * Returns the static logger instance for use throughout the application.
     *
     * <p>This is the preferred method for accessing the logger.</p>
     *
     * @return the static logger instance for application logging
     */
    public static logger getLogger() {
        return instance;
    }

    /**
     * Returns the configured logger instance. (Kept for backward compatibility).
     *
     * @return the configured logger instance
     */
    public logger makeLogger() {
        return instance;
    }

    /**
     * Logs an informational message with an information symbol prefix.
     *
     * @param msg the informational message to log
     */
    public void info(String msg) {
        slf4jLogger.info("ℹ {}", msg);
    }

    /**
     * Logs an informational message alongside an exception.
     *
     * @param msg the informational message to log
     * @param t   the throwable/exception to log
     */
    public void info(String msg, Throwable t) {
        slf4jLogger.info("ℹ {}", msg, t);
    }

    /**
     * Logs a warning message with a warning symbol prefix.
     *
     * @param msg the warning message to log
     */
    public void warning(String msg) {
        slf4jLogger.warn("⚠ {}", msg);
    }

    /**
     * Logs a warning message alongside an exception.
     *
     * @param msg the warning message to log
     * @param t   the throwable/exception to log
     */
    public void warning(String msg, Throwable t) {
        slf4jLogger.warn("⚠ {}", msg, t);
    }

    /**
     * Logs a severe error message with an error symbol prefix.
     *
     * @param msg the severe message to log
     */
    public void severe(String msg) {
        slf4jLogger.error("❌ {}", msg);
    }

    /**
     * Logs a severe error message alongside an exception.
     *
     * @param msg the severe message to log
     * @param t   the throwable/exception to log
     */
    public void severe(String msg, Throwable t) {
        slf4jLogger.error("❌ {}", msg, t);
    }

    /**
     * Logs a message using a java.util.logging Level for backward compatibility.
     *
     * <p>SEVERE and above map to severe, WARNING to warning, INFO to info, and anything
     * below INFO is written at debug level.</p>
     *
     * @param level the Level (e.g., Level.INFO)
     * @param msg   the message to log
     */
    public void log(Level level, String msg) {
        int value = level.intValue();
        if (value >= Level.SEVERE.intValue()) {
            severe(msg);
        } else if (value >= Level.WARNING.intValue()) {
            warning(msg);
        } else if (value >= Level.INFO.intValue()) {
            info(msg);
        } else {
            slf4jLogger.debug(msg);
        }
    }

    /**
     * Logs a message and an exception using a java.util.logging Level for backward compatibility.
     *
     * @param level  the Level
     * @param msg    the message to log
     * @param thrown the exception/throwable to log
     */
    public void log(Level level, String msg, Throwable thrown) {
        int value = level.intValue();
        if (value >= Level.SEVERE.intValue()) {
            severe(msg, thrown);
        } else if (value >= Level.WARNING.intValue()) {
            warning(msg, thrown);
        } else if (value >= Level.INFO.intValue()) {
            info(msg, thrown);
        } else {
            slf4jLogger.debug(msg, thrown);
        }
    }
}
