package net.englandtechnologies.vaultApp;

import javafx.application.Application;
import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.utilities.Detectors.SystemDetector;
import net.englandtechnologies.utilities.logs.ErrorLogger;
import net.englandtechnologies.utilities.logs.EventIds;
import net.englandtechnologies.utilities.logs.EventLevel;
import net.englandtechnologies.utilities.logs.SafeLogger;
import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.config.AppConfig;
import net.englandtechnologies.vaultApp.ui.VaultApp;

/**
 * Application entry point.
 *
 * <p>This class does not extend {@code javafx.application.Application}, which avoids the
 * "JavaFX runtime components are missing" error when run from a plain classpath.</p>
 *
 * <p>Startup order matters because logging comes up in two phases:</p>
 * <ol>
 * <li>Pre-setup logging ({@link SafeLogger}): Windows Event Log or system journal. Works
 * with no files, no config and no logback.</li>
 * <li>Normal logging ({@link logger}): logback files. Configured automatically from
 * {@code logback.xml} the first time it is used, so it is only touched after the
 * configuration has been validated.</li>
 * </ol>
 */
public class Launcher {

    // Set once during startup, read by the rest of the application
    private static volatile AppConfig config;

    private Launcher() {
    }

    /**
     * @return the validated configuration, or null before startup has loaded it
     */
    public static AppConfig getConfig() {
        return config;
    }

    public static void main(String[] args) {
        // 1. Detect the OS first. The pre-setup loggers depend on it.
        SystemDetector.detectOperatingSystem();
        SafeLogger.safeLog("Detected OS: " + SystemDetector.getSystemType().name(),
                EventIds.OS_DETECTED, EventLevel.INFORMATION);
        SafeLogger.safeLog("Launcher main(): Program startup initiated.",
                EventIds.STARTUP_INITIATED, EventLevel.INFORMATION);

        try {
            // 2. Load and validate configuration (reports through pre-setup logging).
            config = AppConfig.load();

            // 3. Switch to normal file logging.
            logger.getLogger().info("Configuration loaded. Server: " + config.serverUrl()
                    + ", override: " + config.isOverrideActive());

            // 4. Prove the key derivation matches the published test vectors before any login is
            //    possible. A mismatch would otherwise look like "wrong password" for everybody.
            if (!ClientKeyDerivation.selfCheck()) {
                throw new IllegalStateException("Key derivation self-check failed.");
            }

            // 5. Launch the UI. This call blocks until the last window is closed.
            SafeLogger.safeLog("Launching application.", EventIds.APP_LAUNCHING, EventLevel.INFORMATION);
            logger.getLogger().info("Startup complete. Opening the login window.");
            Application.launch(VaultApp.class, args);
        } catch (Exception e) {
            SafeLogger.safeLog("Launcher fatal error: " + e.getMessage(),
                    EventIds.LAUNCHER_FATAL, EventLevel.ERROR);
            new ErrorLogger().logError(e);
            System.exit(1);
        }
    }
}
