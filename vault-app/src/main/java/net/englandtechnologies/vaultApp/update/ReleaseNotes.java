package net.englandtechnologies.vaultApp.update;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The rules for reading a GitHub release's title and notes.
 *
 * <ul>
 * <li><b>Update Required.</b> A release is a mandatory update when "Update Required" appears in its
 * <em>header</em>: the release title, a heading line of the notes (a line starting with #), or the first
 * line of the notes. A mention further down in the text does not count, and neither does a negation such as
 * "No update required".</li>
 * <li><b>!IMPORTANT!.</b> Text under a line containing {@code !IMPORTANT!} (until the next heading) is shown
 * in the update prompt.</li>
 * <li><b>Checksums.</b> A line such as {@code SHA256 windows: <64 hex digits>} lets the program verify the
 * download before running it.</li>
 * </ul>
 */
public final class ReleaseNotes {

    private static final Pattern REQUIRED = Pattern.compile("(?i)(?<![a-z])(?<!no )(?<!not )update\\s+required");
    private static final Pattern CHECKSUM = Pattern.compile(
            "(?im)^\\s*[-*]?\\s*sha-?256\\s+(windows|linux|macos)\\s*[:=]\\s*([0-9a-f]{64})\\s*$");

    private ReleaseNotes() {
    }

    /**
     * @param name the release title (may be null)
     * @param body the release notes (may be null)
     */
    public static boolean isUpdateRequired(String name, String body) {
        if (name != null && REQUIRED.matcher(name).find()) {
            return true;
        }
        if (body == null) {
            return false;
        }
        boolean first = true;
        for (String line : body.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if ((first || trimmed.startsWith("#")) && REQUIRED.matcher(trimmed).find()) {
                return true;
            }
            first = false;
        }
        return false;
    }

    /**
     * @return the text of every {@code !IMPORTANT!} section, joined with a separator line, or null if there is none
     */
    public static String importantSection(String body) {
        if (body == null || body.isEmpty()) {
            return null;
        }
        StringBuilder important = new StringBuilder();
        boolean inSection = false;
        for (String line : body.split("\\R")) {
            String normalized = line.replaceAll("#+\\s*", "").replaceAll("\\s+", "").toUpperCase();
            if (normalized.contains("!IMPORTANT!")) {
                if (inSection && !important.isEmpty()) {
                    // Trim first: the previous section ends with a newline already.
                    String trimmed = important.toString().stripTrailing();
                    important.setLength(0);
                    important.append(trimmed).append("\n---\n");
                }
                inSection = true;
                String after = line.replaceFirst("(?i)(#+\\s*)?!\\s*IMPORTANT\\s*!\\s*", "").trim();
                if (!after.isEmpty()) {
                    important.append(after).append("\n");
                }
            } else if (inSection) {
                String trimmed = line.trim();
                if (trimmed.startsWith("#") || (trimmed.toUpperCase().contains("IMPORTANT") && !trimmed.toUpperCase().contains("!IMPORTANT!"))) {
                    inSection = false;
                } else {
                    important.append(line).append("\n");
                }
            }
        }
        String result = important.toString().trim();
        return result.isEmpty() ? null : result;
    }

    /**
     * @return the published SHA-256 of the installer for the target (lower case hex), or null if the notes have none
     */
    public static String checksumFor(String body, UpdateTarget target) {
        if (body == null) {
            return null;
        }
        Matcher m = CHECKSUM.matcher(body);
        while (m.find()) {
            if (m.group(1).equalsIgnoreCase(target.parameter())) {
                return m.group(2).toLowerCase();
            }
        }
        return null;
    }
}
