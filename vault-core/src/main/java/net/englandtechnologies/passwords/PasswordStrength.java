package net.englandtechnologies.passwords;

/**
 * Password strength estimate used by the strength meter (ported unchanged from the original
 * project's PasswordSecurity). It is a rough guide for the user, not a security control: the
 * server never sees passwords, so it cannot enforce anything about them.
 */
public final class PasswordStrength {

    private PasswordStrength() {
    }

    /**
     * @param strength entropy in bits
     * @return the level for that many bits
     */
    public static StrengthLevel getLevel(int strength) {
        if (strength <= 0) return StrengthLevel.UNKNOWN;
        if (strength < 35) return StrengthLevel.WEAK;
        if (strength < 60) return StrengthLevel.MODERATE;
        if (strength < 90) return StrengthLevel.STRONG;
        if (strength < 128) return StrengthLevel.ROBUST;
        return StrengthLevel.UNBREAKABLE;
    }

    /**
     * Estimates entropy as length times log2 of the size of the character pool the password uses
     * (lower case 26, upper case 26, digits 10, anything else 32).
     *
     * @return estimated bits, 0 for an empty password
     */
    public static int calculateRealEntropy(String password) {
        if (password == null || password.isEmpty()) return 0;
        int poolSize = 0;
        if (password.matches(".*[a-z].*")) poolSize += 26;
        if (password.matches(".*[A-Z].*")) poolSize += 26;
        if (password.matches(".*[0-9].*")) poolSize += 10;
        if (password.matches(".*[^a-zA-Z0-9].*")) poolSize += 32;
        if (poolSize == 0) return 0;
        return Math.toIntExact(Math.round(password.length() * (Math.log(poolSize) / Math.log(2))));
    }
}
