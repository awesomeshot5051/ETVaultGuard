package net.englandtechnologies.passwords;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasswordPolicyTest {

    private static final PasswordPolicy STRICT = new PasswordPolicy(14, 40, true, true, true, 60, 90);

    @Test
    void defaultsOnlyEnforceLength() {
        PasswordPolicy d = PasswordPolicy.defaults();
        assertNull(d.check("bob", "twelve chars".toCharArray(), null));
        assertNotNull(d.check("bob", "eleven char".toCharArray(), null));
    }

    @Test
    void lengthLimitsCannotGoBelowTheFloorOrAboveTheCeiling() {
        PasswordPolicy loose = new PasswordPolicy(1, 1000, false, false, false, 0, 0);
        assertNotNull(loose.check("bob", "short".toCharArray(), null));
        assertNull(loose.check("bob", "exactly twelve".toCharArray(), null));
        assertNotNull(loose.check("bob", "x".repeat(129).toCharArray(), null));
    }

    @Test
    void confirmationMustMatch() {
        PasswordPolicy d = PasswordPolicy.defaults();
        assertEquals("The two passwords do not match.",
                d.check("bob", "correct horse battery".toCharArray(), "correct horse batterY".toCharArray()));
        assertNull(d.check("bob", "correct horse battery".toCharArray(), "correct horse battery".toCharArray()));
    }

    @Test
    void passwordMayNotEqualTheUsername() {
        assertNotNull(PasswordPolicy.defaults().check("averyverylongname", "AveryVeryLongName".toCharArray(), null));
    }

    @Test
    void compositionRulesAreEnforced() {
        assertTrue(STRICT.check("x", "alllowercaseletters".toCharArray(), null).contains("uppercase"));
        assertTrue(STRICT.check("x", "NoNumbersInHereAtAll".toCharArray(), null).contains("number"));
        assertTrue(STRICT.check("x", "NoSpecials123456789".toCharArray(), null).contains("special"));
        assertNull(STRICT.check("x", "Good-Pass-Word-123!".toCharArray(), null));
    }

    @Test
    void minimumEntropyIsEnforced() {
        PasswordPolicy p = new PasswordPolicy(12, 128, false, false, false, 100, 90);
        // 12 lower case letters is about 56 bits (these are random letters, not a run or a known password).
        assertTrue(p.check("x", "kjtmwqzvhdpr".toCharArray(), null).contains("too weak"));
        assertNull(p.check("x", "T7#kQ9!mZp2$xW5nLv8".toCharArray(), null));
    }

    @Test
    void maximumLengthOfThePolicyIsEnforced() {
        assertNotNull(STRICT.check("x", ("Aa1!" + "x".repeat(40)).toCharArray(), null));
    }
}
