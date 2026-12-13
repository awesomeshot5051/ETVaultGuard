package net.englandtechnologies.passwords;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Spots passwords that people choose most and that guessing programs try first, and the obvious variations on them.
 *
 * <p>This is a check made by the program, not something a server can enforce (a server never sees the password). It exists
 * because the strength estimate ({@link PasswordStrength}) is only length times the size of the character pool, which rates
 * "passwordpassword" as very strong. Nothing here claims a password that passes is good, only that one that fails is bad.</p>
 *
 * <p>What is refused, after lower-casing and undoing the usual substitutions ({@code @} for a, {@code 0} for o, {@code $} for s,
 * and so on):</p>
 * <ul>
 * <li>a password on the list, with or without spaces and dashes ("correct horse battery staple");</li>
 * <li>a listed word with up to six digits or symbols behind it and up to two in front ("Summer2026!", "!!Password1");</li>
 * <li>one chunk repeated ("passwordpassword", "abababababab");</li>
 * <li>a password that is mostly a run of neighbours on a keyboard row or consecutive characters ("qwertyuiop12", "abcdefghijkl",
 * "112233445566").</li>
 * </ul>
 *
 * <p>Words are <b>not</b> picked apart: a passphrase of several ordinary words ("dragon sunshine monkey") is not refused,
 * because long passphrases of everyday words are good passwords.</p>
 */
public final class CommonPasswords {

    private static final Set<String> LIST = load();
    private static final String[] ROWS = {"qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "abcdefghijklmnopqrstuvwxyz"};

    private CommonPasswords() {
    }

    /**
     * @return true if the password is on the list or an obvious variation of it, or a trivial pattern
     */
    public static boolean isTooCommon(String password) {
        if (password == null || password.isEmpty()) {
            return false;
        }
        String lower = password.toLowerCase(Locale.ROOT);
        String compact = lower.replaceAll("[\\s\\-_.]+", "");
        if (onList(lower) || onList(compact)) {
            return true;
        }
        // "Word + a few digits or symbols": every way of taking up to two characters off the front and up to six off the back
        // (only digits and symbols), so a digit at the edge is tried both as part of the word and as an affix.
        if (affixedWord(compact)) {
            return true;
        }
        return repeatsAChunk(compact) || isMostlyARun(compact);
    }

    private static boolean affixedWord(String s) {
        for (int front = 0; front <= 2 && front < s.length(); front++) {
            if (front > 0 && Character.isLetter(s.charAt(front - 1))) {
                break;
            }
            for (int back = 0; back <= 6 && front + back < s.length(); back++) {
                if (back > 0 && Character.isLetter(s.charAt(s.length() - back))) {
                    break;
                }
                if ((front > 0 || back > 0) && onList(s.substring(front, s.length() - back))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean onList(String s) {
        for (String variant : variants(s)) {
            if (LIST.contains(variant)) {
                return true;
            }
        }
        return false;
    }

    /** The password as typed, and with substitutions undone ("1" is read both as i and as l). */
    private static Set<String> variants(String lower) {
        Set<String> out = new HashSet<>();
        out.add(lower);
        out.add(substitute(lower, 'i'));
        out.add(substitute(lower, 'l'));
        return out;
    }

    private static String substitute(String s, char one) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            b.append(switch (c) {
                case '@', '4' -> 'a';
                case '0' -> 'o';
                case '3' -> 'e';
                case '$', '5' -> 's';
                case '7' -> 't';
                case '1' -> one;
                default -> c;
            });
        }
        return b.toString();
    }

    /** The whole password is one chunk repeated, or a short chunk repeated all the way along. */
    private static boolean repeatsAChunk(String s) {
        int n = s.length();
        for (int k = 1; k <= n / 2; k++) {
            if (n % k == 0 && s.equals(s.substring(0, k).repeat(n / k))) {
                return true;
            }
        }
        for (int k = 1; k <= 4 && n >= 3 * k; k++) {
            boolean all = true;
            for (int i = k; i < n; i++) {
                if (s.charAt(i) != s.charAt(i - k)) {
                    all = false;
                    break;
                }
            }
            if (all) {
                return true;
            }
        }
        return false;
    }

    /** At least four in five neighbouring pairs are the same character, consecutive characters, or neighbours on a keyboard row. */
    private static boolean isMostlyARun(String s) {
        if (s.length() < 4) {
            return false;
        }
        int steps = 0;
        for (int i = 0; i + 1 < s.length(); i++) {
            if (neighbours(s.charAt(i), s.charAt(i + 1))) {
                steps++;
            }
        }
        return steps * 5 >= (s.length() - 1) * 4;
    }

    private static boolean neighbours(char a, char b) {
        if (Math.abs(a - b) <= 1) {
            return true;
        }
        for (String row : ROWS) {
            int x = row.indexOf(a);
            int y = row.indexOf(b);
            if (x >= 0 && y >= 0 && Math.abs(x - y) == 1) {
                return true;
            }
        }
        return false;
    }

    private static Set<String> load() {
        Set<String> set = new HashSet<>();
        try (InputStream in = CommonPasswords.class.getResourceAsStream("/passwords/common-passwords.txt")) {
            if (in == null) {
                throw new IllegalStateException("The list of common passwords is missing from the program.");
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                String entry = line.trim().toLowerCase(Locale.ROOT);
                if (!entry.isEmpty() && !entry.startsWith("#")) {
                    set.add(entry);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return Set.copyOf(set);
    }
}
