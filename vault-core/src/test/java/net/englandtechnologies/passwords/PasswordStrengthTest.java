package net.englandtechnologies.passwords;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PasswordStrengthTest {

    @Test
    void emptyAndNullHaveNoEntropy() {
        assertEquals(0, PasswordStrength.calculateRealEntropy(null));
        assertEquals(0, PasswordStrength.calculateRealEntropy(""));
    }

    @Test
    void entropyIsLengthTimesLog2OfThePool() {
        // 10 lower case letters: pool 26, 10 * log2(26) = 47.0 -> 47
        assertEquals(47, PasswordStrength.calculateRealEntropy("abcdefghij"));
        // 8 digits: pool 10, 8 * log2(10) = 26.6 -> 27
        assertEquals(27, PasswordStrength.calculateRealEntropy("12345678"));
        // lower + upper + digit + special: pool 94, 4 * log2(94) = 26.2 -> 26
        assertEquals(26, PasswordStrength.calculateRealEntropy("aB3!"));
    }

    @Test
    void levelsHaveTheDocumentedBoundaries() {
        assertEquals(StrengthLevel.UNKNOWN, PasswordStrength.getLevel(0));
        assertEquals(StrengthLevel.WEAK, PasswordStrength.getLevel(34));
        assertEquals(StrengthLevel.MODERATE, PasswordStrength.getLevel(35));
        assertEquals(StrengthLevel.STRONG, PasswordStrength.getLevel(60));
        assertEquals(StrengthLevel.ROBUST, PasswordStrength.getLevel(90));
        assertEquals(StrengthLevel.UNBREAKABLE, PasswordStrength.getLevel(128));
    }
}
