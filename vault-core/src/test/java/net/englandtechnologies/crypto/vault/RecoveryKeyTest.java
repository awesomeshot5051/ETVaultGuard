package net.englandtechnologies.crypto.vault;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.HexFormat;
import java.util.Properties;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The recovery key and its text form. The sample text is the one an independent Python implementation wrote
 * ({@code verify_recovery.py}), so the two cannot share a mistake in the encoding.
 */
class RecoveryKeyTest {

    private static final Properties V = new Properties();

    static {
        try (InputStream in = RecoveryKeyTest.class.getResourceAsStream("/recovery-vectors.properties")) {
            V.load(in);
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private static byte[] sampleBytes() {
        return HexFormat.of().parseHex(V.getProperty("recoveryKeyHex"));
    }

    private static void malformed(String text) {
        VaultException e = assertThrows(VaultException.class, () -> RecoveryKey.parse(text), "should be refused: " + text);
        assertEquals(VaultException.Kind.MALFORMED, e.kind());
    }

    @Test
    void theTextFormIsTheOneTheIndependentImplementationWrote() {
        try (RecoveryKey key = RecoveryKey.of(sampleBytes())) {
            assertEquals(V.getProperty("text"), key.display());
        }
    }

    @Test
    void aNewKeyHasFourteenGroupsOfFourAndReadsBackToTheSameBytes() {
        Pattern shape = Pattern.compile("([0-9A-HJKMNP-TV-Z]{4}-){13}[0-9A-HJKMNP-TV-Z]{4}");
        for (int i = 0; i < 200; i++) {
            try (RecoveryKey key = RecoveryKey.generate()) {
                String text = key.display();
                assertTrue(shape.matcher(text).matches(), text);
                try (RecoveryKey back = RecoveryKey.parse(text)) {
                    assertArrayEquals(key.copyBytes(), back.copyBytes());
                }
            }
        }
    }

    @Test
    void twoNewKeysDiffer() {
        try (RecoveryKey a = RecoveryKey.generate(); RecoveryKey b = RecoveryKey.generate()) {
            assertNotEquals(a.display(), b.display());
        }
    }

    @Test
    void caseDashesSpacesAndLookAlikesAreForgiven() {
        String text = V.getProperty("text");
        assertTrue(text.contains("0") && text.contains("1"), "the sample must contain a zero and a one for this test");
        String sloppy = text.toLowerCase().replace('0', 'o').replace('1', 'l').replace("-", " ");
        try (RecoveryKey key = RecoveryKey.parse("  " + sloppy + "\n")) {
            assertArrayEquals(sampleBytes(), key.copyBytes());
        }
        try (RecoveryKey key = RecoveryKey.parse(text.replace("-", "").replace('1', 'I'))) {
            assertArrayEquals(sampleBytes(), key.copyBytes());
        }
    }

    @Test
    void anyOneWrongCharacterIsRefused() {
        String text = V.getProperty("text");
        String alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        int tried = 0;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == '-') {
                continue;
            }
            for (char replacement : alphabet.toCharArray()) {
                if (replacement == text.charAt(i)) {
                    continue;
                }
                malformed(text.substring(0, i) + replacement + text.substring(i + 1));
                tried++;
            }
        }
        assertEquals(56 * 31, tried);
    }

    @Test
    void aMissingExtraOrForeignCharacterIsRefused() {
        String text = V.getProperty("text");
        malformed(null);
        malformed("");
        malformed(text.substring(1));
        malformed(text + "0");
        malformed(text.replace("-", "").substring(0, 40));
        malformed(text.substring(0, 10) + "U" + text.substring(11));
        malformed(text.substring(0, 10) + "!" + text.substring(11));
        malformed(text.substring(0, 10) + "é" + text.substring(11));
    }

    @Test
    void paddingBitsThatAreNotZeroAreRefusedSoEveryKeyHasOneText() {
        String text = V.getProperty("text").replace("-", "");
        String alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        int last = alphabet.indexOf(text.charAt(51));
        char changed = alphabet.charAt(last ^ 1); // flips a padding bit only
        malformed(text.substring(0, 51) + changed + text.substring(52));
    }

    @Test
    void aClosedKeyGivesNothingAndShowsNothingInItsDescription() {
        RecoveryKey key = RecoveryKey.of(sampleBytes());
        assertFalse(key.toString().contains(V.getProperty("text").substring(0, 4)));
        key.close();
        assertThrows(IllegalStateException.class, key::copyBytes);
        assertThrows(IllegalArgumentException.class, () -> RecoveryKey.of(new byte[31]));
    }
}
