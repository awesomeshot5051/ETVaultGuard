package net.englandtechnologies.vaultApp.update;

/**
 * Comparing version numbers such as {@code 10.0}, {@code v10.0.1} or {@code 10.1-beta}.
 */
public final class Versions {

    private Versions() {
    }

    /**
     * @return the dotted numbers at the start of the text, without a leading "v" and without any suffix
     * ("v10.1-beta" becomes "10.1"), or an empty string if there are none
     */
    public static String normalize(String version) {
        if (version == null) {
            return "";
        }
        String text = version.trim();
        if (text.startsWith("v") || text.startsWith("V")) {
            text = text.substring(1);
        }
        int end = 0;
        while (end < text.length() && (Character.isDigit(text.charAt(end)) || text.charAt(end) == '.')) {
            end++;
        }
        String numbers = text.substring(0, end);
        return numbers.matches("\\d+(\\.\\d+)*") ? numbers : "";
    }

    /**
     * @return true only if {@code remote} is a higher version than {@code local}. Text that is not a
     * version never counts as newer (so a malformed release can never force an update).
     */
    public static boolean isNewer(String remote, String local) {
        String r = normalize(remote);
        String l = normalize(local);
        if (r.isEmpty() || l.isEmpty()) {
            return false;
        }
        String[] rp = r.split("\\.");
        String[] lp = l.split("\\.");
        for (int i = 0; i < Math.max(rp.length, lp.length); i++) {
            long rv = i < rp.length ? parse(rp[i]) : 0;
            long lv = i < lp.length ? parse(lp[i]) : 0;
            if (rv != lv) {
                return rv > lv;
            }
        }
        return false;
    }

    private static long parse(String part) {
        try {
            return Long.parseLong(part);
        } catch (NumberFormatException e) {
            return Long.MAX_VALUE; // absurdly long number: treat as huge, not as a crash
        }
    }
}
