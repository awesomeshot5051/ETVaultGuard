package net.englandtechnologies.vaultApp.ui.vault;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * How the vault window shows sizes, dates and progress, in one place and without JavaFX so it can be tested.
 */
public final class Format {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());

    private Format() {
    }

    /**
     * @return a size for people: bytes, KB, MB, GB or TB with one decimal
     */
    public static String size(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024;
            unit++;
        }
        return String.format(Locale.ROOT, "%.1f %s", value, units[unit]);
    }

    public static String time(long epochMillis) {
        return epochMillis <= 0 ? "" : TIME.format(Instant.ofEpochMilli(epochMillis));
    }

    /**
     * The line under the progress bar: "Encrypting 12 of 340 files (1.2 GB of 4.5 GB)".
     */
    public static String progress(String verb, long filesDone, long filesTotal, long bytesDone, long bytesTotal) {
        String files = filesDone + " of " + filesTotal + (filesTotal == 1 ? " file" : " files");
        return bytesTotal > 0 ? verb + " " + files + " (" + size(bytesDone) + " of " + size(bytesTotal) + ")" : verb + " " + files;
    }

    /**
     * @return how far along, 0 to 1. Bytes are used when there are any (so one huge file moves the bar), otherwise files.
     */
    public static double fraction(long filesDone, long filesTotal, long bytesDone, long bytesTotal) {
        if (bytesTotal > 0) {
            return Math.min(1.0, bytesDone / (double) bytesTotal);
        }
        return filesTotal > 0 ? Math.min(1.0, filesDone / (double) filesTotal) : 0;
    }
}
