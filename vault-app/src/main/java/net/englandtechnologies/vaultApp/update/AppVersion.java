package net.englandtechnologies.vaultApp.update;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * The version of the running program, from version.properties (filled in by the build from
 * gradle.properties).
 */
public final class AppVersion {

    private AppVersion() {
    }

    /**
     * @return the version, or "unknown" if it cannot be read
     */
    public static String current() {
        try (InputStream in = AppVersion.class.getResourceAsStream("/version.properties")) {
            if (in == null) {
                return "unknown";
            }
            Properties props = new Properties();
            props.load(in);
            return props.getProperty("app.version", "unknown");
        } catch (IOException e) {
            return "unknown";
        }
    }
}
