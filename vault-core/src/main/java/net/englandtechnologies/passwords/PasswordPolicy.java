package net.englandtechnologies.passwords;

import java.util.Arrays;

/**
 * The rules a new password must meet. The server stores the policy and hands it to the client;
 * because the server never sees passwords, this client-side check is the only place it is
 * enforced (the one exception is expiry, which the server enforces itself).
 *
 * @param minLength       shortest allowed password, at least {@value #FLOOR_LENGTH}
 * @param maxLength       longest allowed password, at most {@value #CEILING_LENGTH}
 * @param minEntropyBits  smallest estimated strength in bits (0 for no minimum)
 * @param expirationDays  days after which a password must be changed (0 for never)
 */
public record PasswordPolicy(int minLength, int maxLength, boolean requireUppercase, boolean requireNumber,
                             boolean requireSpecial, int minEntropyBits, int expirationDays) {

    public static final int FLOOR_LENGTH = 12;
    public static final int CEILING_LENGTH = 128;

    /**
     * @return the policy used until the server's is known: length rules only
     */
    public static PasswordPolicy defaults() {
        return new PasswordPolicy(FLOOR_LENGTH, CEILING_LENGTH, false, false, false, 0, 90);
    }

    /**
     * @param confirmation the repeated password, or null when the screen has no repeat field
     * @return a message describing the first problem, or null if the password is acceptable
     */
    public String check(String username, char[] password, char[] confirmation) {
        int min = Math.max(minLength, FLOOR_LENGTH);
        int max = Math.min(maxLength, CEILING_LENGTH);
        if (password.length < min || password.length > max) {
            return "The password must be " + min + " to " + max + " characters.";
        }
        if (confirmation != null && !Arrays.equals(password, confirmation)) {
            return "The two passwords do not match.";
        }
        String text = new String(password);
        if (text.equalsIgnoreCase(username.trim())) {
            return "The password must not be the same as the username.";
        }
        if (CommonPasswords.isTooCommon(text)) {
            return "This password is too common or too predictable. Pick something longer, or a few unrelated words.";
        }
        if (requireUppercase && text.chars().noneMatch(Character::isUpperCase)) {
            return "The password must contain an uppercase letter (A-Z).";
        }
        if (requireNumber && text.chars().noneMatch(Character::isDigit)) {
            return "The password must contain a number (0-9).";
        }
        if (requireSpecial && text.chars().allMatch(Character::isLetterOrDigit)) {
            return "The password must contain a special character (for example !@#).";
        }
        if (minEntropyBits > 0 && PasswordStrength.calculateRealEntropy(text) < minEntropyBits) {
            return "The password is too weak (it needs at least " + minEntropyBits + " bits of strength).";
        }
        return null;
    }
}
