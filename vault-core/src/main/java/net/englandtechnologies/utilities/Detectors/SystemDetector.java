package net.englandtechnologies.utilities.Detectors;

/**
 * Detects the operating system once and caches the result.
 *
 * <p>Detection is lazy: if {@link #getSystemType()} is called before
 * {@link #detectOperatingSystem()}, it detects first. This matters for the pre-setup
 * loggers, whose static initializers read the system type and must never see null.</p>
 */
public class SystemDetector {
    private static volatile SYSTEM_TYPE systemType;

    public static synchronized void detectOperatingSystem() {
        String os = System.getProperty("os.name").toLowerCase();
        if (os.contains("win")) {
            systemType = SYSTEM_TYPE.WINDOWS;
        } else if (os.contains("mac")) {
            systemType = SYSTEM_TYPE.MACOS;
        } else if (os.contains("nix") || os.contains("nux") || os.contains("aix")) {
            systemType = SYSTEM_TYPE.LINUX;
        } else {
            systemType = SYSTEM_TYPE.OTHER;
        }
    }

    public static SYSTEM_TYPE getSystemType() {
        if (systemType == null) {
            detectOperatingSystem();
        }
        return systemType;
    }

}
