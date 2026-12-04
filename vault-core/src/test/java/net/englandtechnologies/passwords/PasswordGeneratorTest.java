package net.englandtechnologies.passwords;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A generated password must always satisfy the policy it was generated for, whatever the policy, and
 * must be unpredictable.
 */
class PasswordGeneratorTest {

    private static final PasswordPolicy STRICT = new PasswordPolicy(16, 40, true, true, true, 110, 90);

    @Test
    void theDefaultIsTwentyCharactersWithEveryKindOfCharacter() {
        String p = PasswordGenerator.generate(PasswordPolicy.defaults());
        assertEquals(PasswordGenerator.DEFAULT_LENGTH, p.length());
        assertTrue(p.chars().anyMatch(Character::isUpperCase));
        assertTrue(p.chars().anyMatch(Character::isLowerCase));
        assertTrue(p.chars().anyMatch(Character::isDigit));
        assertTrue(p.chars().anyMatch(c -> !Character.isLetterOrDigit(c)));
    }

    @Test
    void itAlwaysSatisfiesThePolicyItWasGivenAcrossManyPolicies() {
        PasswordPolicy[] policies = {
                PasswordPolicy.defaults(), STRICT,
                new PasswordPolicy(12, 12, true, true, true, 0, 0),
                new PasswordPolicy(30, 128, true, true, true, 190, 0),
                new PasswordPolicy(12, 128, false, false, false, 250, 90),
        };
        SecureRandom random = new SecureRandom();
        for (PasswordPolicy policy : policies) {
            for (int i = 0; i < 300; i++) {
                String p = PasswordGenerator.generate(policy, random);
                assertNull(policy.check("someone", p.toCharArray(), p.toCharArray()), policy + " produced " + p);
            }
        }
    }

    @Test
    void theLengthFollowsThePolicy() {
        assertEquals(30, PasswordGenerator.generate(new PasswordPolicy(30, 128, false, false, false, 0, 0)).length());
        assertEquals(12, PasswordGenerator.generate(new PasswordPolicy(12, 12, false, false, false, 0, 0)).length());
        assertTrue(PasswordGenerator.generate(STRICT).length() >= 16);
        assertTrue(PasswordGenerator.generate(STRICT).length() <= 40);
    }

    @Test
    void aStrengthRequirementRaisesTheLengthButNeverPastTheMaximum() {
        String p = PasswordGenerator.generate(new PasswordPolicy(12, 40, false, false, false, 200, 0));
        assertTrue(PasswordStrength.calculateRealEntropy(p) >= 200);
        assertTrue(p.length() <= 40);
        assertThrows(IllegalStateException.class,
                () -> PasswordGenerator.generate(new PasswordPolicy(12, 12, false, false, false, 256, 0)),
                "a requirement no password of the allowed length can meet must fail loudly, not return a weak one");
    }

    @Test
    void lookAlikeCharactersAreNeverUsed() {
        for (int i = 0; i < 500; i++) {
            String p = PasswordGenerator.generate(PasswordPolicy.defaults());
            for (char c : "Il1O0".toCharArray()) {
                assertTrue(p.indexOf(c) < 0, "found " + c + " in " + p);
            }
            assertTrue(p.matches("[A-HJ-NP-Za-km-z2-9!@#$%&*?\\-_=+]+"), p);
        }
    }

    @Test
    void passwordsDoNotRepeat() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 2000; i++) {
            assertTrue(seen.add(PasswordGenerator.generate(PasswordPolicy.defaults())), "a password repeated");
        }
    }

    @Test
    void everyPositionAndEveryClassIsReachable() {
        // The guaranteed characters are shuffled: a digit must be able to appear first, and a special last.
        boolean digitFirst = false;
        boolean specialLast = false;
        Random random = new Random(42);
        for (int i = 0; i < 400; i++) {
            String p = PasswordGenerator.generate(PasswordPolicy.defaults(), random);
            digitFirst |= Character.isDigit(p.charAt(0));
            specialLast |= !Character.isLetterOrDigit(p.charAt(p.length() - 1));
        }
        assertTrue(digitFirst && specialLast);
    }

    @Test
    void theSuppliedRandomnessIsReallyUsed() {
        // Same seed, same password; different seed, different password: nothing hidden, nothing fixed.
        assertEquals(PasswordGenerator.generate(PasswordPolicy.defaults(), new Random(7)),
                PasswordGenerator.generate(PasswordPolicy.defaults(), new Random(7)));
        assertTrue(!PasswordGenerator.generate(PasswordPolicy.defaults(), new Random(7))
                .equals(PasswordGenerator.generate(PasswordPolicy.defaults(), new Random(8))));
    }
}
