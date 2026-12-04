package net.englandtechnologies.passwords;

import java.security.SecureRandom;
import java.util.random.RandomGenerator;

/**
 * Generates random passwords that satisfy a {@link PasswordPolicy}, for example the temporary password an
 * admin hands to a new user.
 *
 * <ul>
 * <li>Randomness comes from a {@link SecureRandom} (the overload that takes another generator is for tests).</li>
 * <li>Every password contains a lower case letter, an upper case letter, a digit and a special character, so
 * any composition rule the policy has is met.</li>
 * <li>Look-alike characters are left out (I, l, 1, O, 0) and the special characters are ones that are easy to
 * type and survive copying, so the password can be read out or typed without mistakes.</li>
 * <li>The default length is 20, raised if the policy needs more (minimum length or minimum strength) and
 * never beyond the policy's maximum.</li>
 * </ul>
 */
public final class PasswordGenerator {

    public static final int DEFAULT_LENGTH = 20;

    private static final String UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private static final String LOWER = "abcdefghijkmnpqrstuvwxyz";
    private static final String DIGITS = "23456789";
    private static final String SPECIAL = "!@#$%&*?-_=+";
    private static final String ALL = UPPER + LOWER + DIGITS + SPECIAL;

    private static final SecureRandom SECURE = new SecureRandom();
    private static final int MAX_ATTEMPTS = 50;

    private PasswordGenerator() {
    }

    /**
     * @return a new random password that satisfies the policy
     * @throws IllegalStateException if the policy cannot be satisfied at all (for example a minimum
     *                               strength that even the longest allowed password cannot reach)
     */
    public static String generate(PasswordPolicy policy) {
        return generate(policy, SECURE);
    }

    /**
     * Like {@link #generate(PasswordPolicy)} with a given source of randomness. Use a
     * {@link SecureRandom} for real passwords.
     */
    public static String generate(PasswordPolicy policy, RandomGenerator random) {
        int min = Math.max(policy.minLength(), PasswordPolicy.FLOOR_LENGTH);
        int max = Math.min(policy.maxLength(), PasswordPolicy.CEILING_LENGTH);
        int length = Math.max(min, Math.min(DEFAULT_LENGTH, max));

        for (; length <= max; length++) {
            for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
                String candidate = build(length, random);
                if (policy.check("", candidate.toCharArray(), null) == null) {
                    return candidate;
                }
            }
        }
        throw new IllegalStateException("The password policy cannot be satisfied by any password of 12 to 128 characters.");
    }

    private static String build(int length, RandomGenerator random) {
        char[] chars = new char[length];
        chars[0] = pick(UPPER, random);
        chars[1] = pick(LOWER, random);
        chars[2] = pick(DIGITS, random);
        chars[3] = pick(SPECIAL, random);
        for (int i = 4; i < length; i++) {
            chars[i] = pick(ALL, random);
        }
        // Fisher-Yates, so the guaranteed characters are not always at the front.
        for (int i = length - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            char t = chars[i];
            chars[i] = chars[j];
            chars[j] = t;
        }
        return new String(chars);
    }

    private static char pick(String from, RandomGenerator random) {
        return from.charAt(random.nextInt(from.length()));
    }
}
