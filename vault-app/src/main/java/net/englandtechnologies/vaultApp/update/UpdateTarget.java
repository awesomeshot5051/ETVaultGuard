package net.englandtechnologies.vaultApp.update;

import net.englandtechnologies.utilities.Detectors.SYSTEM_TYPE;
import net.englandtechnologies.utilities.Detectors.SystemDetector;

/**
 * Which installer the download service should hand out for this computer.
 */
public enum UpdateTarget {
    WINDOWS(".exe", "windows"),
    LINUX(".deb", "linux"),
    MACOS(".pkg", "macos");

    private final String extension;
    private final String parameter;

    UpdateTarget(String extension, String parameter) {
        this.extension = extension;
        this.parameter = parameter;
    }

    /** The installer file extension. */
    public String extension() {
        return extension;
    }

    /** The value of the {@code os} parameter the download service expects. */
    public String parameter() {
        return parameter;
    }

    /**
     * @return the target for the computer the program runs on. Anything unknown gets the Windows installer,
     * as in the original program.
     */
    public static UpdateTarget current() {
        SYSTEM_TYPE type = SystemDetector.getSystemType();
        return switch (type) {
            case LINUX -> LINUX;
            case MACOS -> MACOS;
            default -> WINDOWS;
        };
    }
}
