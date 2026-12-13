package net.englandtechnologies.passwords;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What counts as too common, and, just as important, what must never be refused.
 */
class CommonPasswordsTest {

    private static void refused(String password) {
        assertTrue(CommonPasswords.isTooCommon(password), "should be refused: " + password);
    }

    private static void allowed(String password) {
        assertFalse(CommonPasswords.isTooCommon(password), "should be allowed: " + password);
    }

    @Test
    void wellKnownPasswordsAreRefusedWhateverTheCase() {
        for (String p : List.of("password", "PASSWORD", "Password", "qwertyuiop", "iloveyou", "letmein", "Administrator", "trustno1")) {
            refused(p);
        }
    }

    @Test
    void aWordWithAFewDigitsOrSymbolsAroundItIsRefused() {
        for (String p : List.of("Password123", "Password1234!", "Summer2026!", "Welcome1", "monkey99", "!!Password1", "dragon2026",
                "Football123#", "qwerty12345", "admin2024")) {
            refused(p);
        }
    }

    @Test
    void theUsualSubstitutionsDoNotHelp() {
        for (String p : List.of("P@ssw0rd", "p@$$w0rd", "Passw0rd123", "L3tm31n", "Dr4g0n99", "w3lc0me1", "1l0v3y0u", "!1l0veyou")) {
            refused(p);
        }
    }

    @Test
    void famousPhrasesAreRefusedWithOrWithoutSpacesAndDashes() {
        refused("correct horse battery staple");
        refused("Correct-Horse-Battery-Staple");
        refused("correcthorsebatterystaple");
        refused("the quick brown fox");
        refused("let me in please");
    }

    @Test
    void oneChunkRepeatedIsRefused() {
        for (String p : List.of("passwordpassword", "abababababab", "aaaaaaaaaaaa", "123123123123", "xyzxyzxyzxyz", "qwertyqwerty",
                "abcdefabcdef", "SecretSecretSecret", "a1a1a1a1a1a1")) {
            refused(p);
        }
    }

    @Test
    void runsOfNeighbouringKeysAndConsecutiveCharactersAreRefused() {
        for (String p : List.of("abcdefghijkl", "123456789012", "987654321098", "qwertyuiopas", "asdfghjklzxc", "zxcvbnmasdfg",
                "112233445566", "1234567890123", "lkjhgfdsapoi")) {
            refused(p);
        }
    }

    @Test
    void passphrasesOfOrdinaryWordsAreNotRefused() {
        // Several everyday words (some of them common passwords by themselves) make a good passphrase.
        for (String p : List.of("dragon sunshine monkey", "orbit canyon velvet mosaic", "purple elephant dances quietly",
                "coffee mountain bicycle lantern", "Sunshine Dragon Football Princess", "my cat eats green apples every tuesday")) {
            allowed(p);
        }
    }

    @Test
    void randomLookingPasswordsAreNotRefused() {
        for (String p : List.of("Tr0ub4dor&3xyzq", "k9#Vm2$pLw8!nQ4z", "x7Fq-29mZd-Lp4r", "vB3^tN8&yH5*uJ1m", "Zq4%wE7!rT2@yU9o")) {
            allowed(p);
        }
    }

    @Test
    void aRealWordWithLettersAddedIsNotTheSameAsThatWord() {
        allowed("passwordx9Kq2LmZ");
        allowed("monkeyingaroundtown");
        allowed("summertimeblues2026");
    }

    @Test
    void nothingTheGeneratorMakesIsEverRefused() {
        SecureRandom random = new SecureRandom();
        for (int i = 0; i < 20_000; i++) {
            char[] chars = new char[16 + random.nextInt(8)];
            String alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*-_=+";
            for (int c = 0; c < chars.length; c++) {
                chars[c] = alphabet.charAt(random.nextInt(alphabet.length()));
            }
            assertFalse(CommonPasswords.isTooCommon(new String(chars)), "a random password was refused: " + new String(chars));
        }
    }

    @Test
    void edgeCasesDoNotFail() {
        assertFalse(CommonPasswords.isTooCommon(null));
        assertFalse(CommonPasswords.isTooCommon(""));
        allowed("日本語のパスワードを使う");
        allowed("🔐🔑🗝🔒🔏🛡");
    }

    @Test
    void thePolicyUsesItWithAClearMessage() {
        PasswordPolicy policy = PasswordPolicy.defaults();
        String message = policy.check("bob", "Password1234!".toCharArray(), null);
        assertNotNull(message);
        assertTrue(message.contains("too common"), message);
        assertEquals(message, policy.check("bob", "P@ssw0rd1234".toCharArray(), null));
        assertNull(policy.check("bob", "orbit canyon velvet mosaic".toCharArray(), null));
        // The length rule still comes first for a short one.
        assertTrue(policy.check("bob", "password".toCharArray(), null).contains("12 to 128"));
    }
}
