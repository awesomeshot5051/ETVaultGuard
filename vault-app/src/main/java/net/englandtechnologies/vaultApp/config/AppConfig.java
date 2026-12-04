package net.englandtechnologies.vaultApp.config;

import net.englandtechnologies.utilities.logs.EventIds;
import net.englandtechnologies.utilities.logs.EventLevel;
import net.englandtechnologies.utilities.logs.SafeLogger;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.Properties;

/**
 * Immutable application configuration.
 *
 * <p>Values come from two places, in this order:</p>
 * <ol>
 * <li>{@code /default-config.properties} inside the application (required, no secrets)</li>
 * <li>{@code config.properties} in the working directory (optional override)</li>
 * </ol>
 *
 * <p>Loading happens before logback is configured, so this class reports through
 * {@link SafeLogger}. Values are validated once in {@link #load()}, so the getters never fail.</p>
 */
public final class AppConfig {

    private static final String DEFAULTS_RESOURCE = "/default-config.properties";
    private static final Path OVERRIDE_FILE = Paths.get("config.properties");

    private final boolean overrideActive;
    private final String serverUrl;
    private final Duration connectTimeout;
    private final Duration requestTimeout;
    private final Path serverCaFile;
    private final boolean updateCheckEnabled;
    private final String updateReleasesUrl;
    private final String updateDownloadUrl;

    private AppConfig(boolean overrideActive, String serverUrl, Duration connectTimeout, Duration requestTimeout,
                      Path serverCaFile, boolean updateCheckEnabled, String updateReleasesUrl, String updateDownloadUrl) {
        this.overrideActive = overrideActive;
        this.serverUrl = serverUrl;
        this.connectTimeout = connectTimeout;
        this.requestTimeout = requestTimeout;
        this.serverCaFile = serverCaFile;
        this.updateCheckEnabled = updateCheckEnabled;
        this.updateReleasesUrl = updateReleasesUrl;
        this.updateDownloadUrl = updateDownloadUrl;
    }

    /**
     * Builds a configuration directly, with the same validation as {@link #load()}. For tests and
     * for code that must not read files.
     *
     * @param serverCaFile a PEM certificate to trust instead of the JVM's store, or null
     * @throws IllegalArgumentException if a value is invalid
     */
    public static AppConfig of(String serverUrl, Duration connectTimeout, Duration requestTimeout, Path serverCaFile) {
        Properties props = new Properties();
        props.setProperty("server.url", serverUrl);
        return new AppConfig(false, requireHttpsUrl(props, "server.url"), requireRange(connectTimeout, "connect timeout"),
                requireRange(requestTimeout, "request timeout"), serverCaFile,
                false, "https://updates.invalid/latest", "https://updates.invalid/download");
    }

    private static Duration requireRange(Duration value, String name) {
        if (value == null || value.toSeconds() < 1 || value.toSeconds() > 300) {
            throw new IllegalArgumentException(name + " must be between 1 and 300 seconds.");
        }
        return value;
    }

    /**
     * Loads and validates the configuration.
     *
     * @return the validated configuration
     * @throws IOException              if the built-in defaults are missing or unreadable
     * @throws IllegalArgumentException if a value is missing or invalid
     */
    public static AppConfig load() throws IOException {
        Properties props = new Properties();

        SafeLogger.safeLog("Loading default-config.properties from resources.",
                EventIds.CONFIG_DEFAULT_LOADING, EventLevel.INFORMATION);
        try (InputStream in = AppConfig.class.getResourceAsStream(DEFAULTS_RESOURCE)) {
            if (in == null) {
                SafeLogger.safeLog("CRITICAL: default-config.properties missing from the application.",
                        EventIds.CONFIG_DEFAULT_MISSING, EventLevel.ERROR);
                throw new FileNotFoundException("default-config.properties missing.");
            }
            props.load(in);
        }

        boolean override = false;
        if (Files.isRegularFile(OVERRIDE_FILE)) {
            try (InputStream in = Files.newInputStream(OVERRIDE_FILE)) {
                props.load(in);
                override = true;
                SafeLogger.safeLog("External config.properties loaded, override mode active.",
                        EventIds.CONFIG_OVERRIDE_ACTIVE, EventLevel.INFORMATION);
            }
        } else {
            SafeLogger.safeLog("No external config.properties found. Running with defaults.",
                    EventIds.CONFIG_DEFAULT_MODE, EventLevel.INFORMATION);
        }

        try {
            AppConfig config = new AppConfig(
                    override,
                    requireHttpsUrl(props, "server.url"),
                    requireSeconds(props, "http.connect-timeout-seconds"),
                    requireSeconds(props, "http.request-timeout-seconds"),
                    optionalCaFile(props, "server.ca-file"),
                    Boolean.parseBoolean(props.getProperty("update.check-enabled", "true").trim()),
                    requireHttpsUrl(props, "update.releases-url"),
                    requireHttpsUrl(props, "update.download-url")
            );
            SafeLogger.safeLog("Configuration validated.", EventIds.CONFIG_LOADED, EventLevel.INFORMATION);
            return config;
        } catch (IllegalArgumentException e) {
            SafeLogger.safeLog("Invalid configuration: " + e.getMessage(),
                    EventIds.CONFIG_INVALID, EventLevel.ERROR);
            throw e;
        }
    }

    private static String requireHttpsUrl(Properties props, String key) {
        String value = props.getProperty(key);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(key + " is missing.");
        }
        URI uri;
        try {
            uri = URI.create(value.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(key + " is not a valid URL.");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
            throw new IllegalArgumentException(key + " must be an https URL.");
        }
        String url = uri.toString();
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    private static Path optionalCaFile(Properties props, String key) {
        String value = props.getProperty(key);
        if (value == null || value.isBlank()) {
            return null;
        }
        Path path = Paths.get(value.trim());
        if (!Files.isRegularFile(path) || !Files.isReadable(path)) {
            throw new IllegalArgumentException(key + " must point to a readable certificate file.");
        }
        return path;
    }

    private static Duration requireSeconds(Properties props, String key) {
        String value = props.getProperty(key);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(key + " is missing.");
        }
        try {
            int seconds = Integer.parseInt(value.trim());
            if (seconds < 1 || seconds > 300) {
                throw new IllegalArgumentException(key + " must be between 1 and 300.");
            }
            return Duration.ofSeconds(seconds);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be a whole number.");
        }
    }

    /**
     * @return true if a {@code config.properties} file was found and applied
     */
    public boolean isOverrideActive() {
        return overrideActive;
    }

    /**
     * @return the server base URL, always https, without a trailing slash
     */
    public String serverUrl() {
        return serverUrl;
    }

    /**
     * @return the maximum time to establish a connection
     */
    public Duration connectTimeout() {
        return connectTimeout;
    }

    /**
     * @return the maximum time to wait for a response
     */
    public Duration requestTimeout() {
        return requestTimeout;
    }

    /**
     * @return a PEM file holding the only certificate (or CA certificate) the client trusts for the
     * server, or null to use the JVM's normal trust store. Intended for a development server with a
     * self-signed certificate. Leave it unset in production.
     */
    public Path serverCaFile() {
        return serverCaFile;
    }

    /**
     * @return whether the program checks for a newer release when it starts
     */
    public boolean updateCheckEnabled() {
        return updateCheckEnabled;
    }

    /**
     * @return the https URL of the "latest release" description (GitHub's API)
     */
    public String updateReleasesUrl() {
        return updateReleasesUrl;
    }

    /**
     * @return the https URL of the service that hands out the installer
     */
    public String updateDownloadUrl() {
        return updateDownloadUrl;
    }
}
