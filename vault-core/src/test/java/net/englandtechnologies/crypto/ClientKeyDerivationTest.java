package net.englandtechnologies.crypto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * The key derivation must match the server byte for byte. These are the published test vectors
 * from docs/API.md; the server's own tests check the same three, so a change on
 * either side that breaks compatibility fails a test here or there.
 */
class ClientKeyDerivationTest {

    private static byte[] salt() {
        byte[] salt = new byte[16];
        for (int i = 0; i < 16; i++) {
            salt[i] = (byte) i;
        }
        return salt;
    }

    private static String authKey(String password, KdfParameters params) {
        try (DerivedKeys keys = ClientKeyDerivation.derive(password.toCharArray(), salt(), params)) {
            return keys.authKeyText();
        }
    }

    @Test
    void vector1_defaultParameters() {
        assertEquals("UcHyPr4TPJq2ar68HuK-TZW0Jv4eSZiLETOxsNCC36Y",
                authKey("correct horse battery staple", new KdfParameters(3, 65536, 4)));
    }

    @Test
    void vector2_cheapParameters() {
        assertEquals("VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8",
                authKey("correct horse battery staple", new KdfParameters(1, 8192, 1)));
    }

    @Test
    void vector3_unicodePasswordIsNormalizedFirst() {
        // Typed precomposed, with a circled digit one that NFKC turns into "1".
        assertEquals("c7bi9Cpm21y_tbC54JQ-BPCxtxWfvFmguPGI28Zpmjo",
                authKey("Ünïcödé Pässwörd ①", new KdfParameters(1, 8192, 1)));
    }

    @Test
    void decomposedAndPrecomposedPasswordsGiveTheSameKey() {
        KdfParameters p = new KdfParameters(1, 8192, 1);
        assertEquals(authKey("café au lait 2026", p), authKey("café au lait 2026", p));
    }

    @Test
    void authKeyAndEncKeyAreDifferent() {
        try (DerivedKeys keys = ClientKeyDerivation.derive("some long password".toCharArray(), salt(),
                new KdfParameters(1, 8192, 1))) {
            assertNotEquals(keys.authKeyText(), java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(keys.encKeyCopy()));
        }
    }

    @Test
    void authKeyTextIs43UrlSafeCharacters() {
        String text = authKey("another long password", new KdfParameters(1, 8192, 1));
        assertEquals(43, text.length());
        assertTrue(text.matches("[A-Za-z0-9_-]{43}"));
    }

    @Test
    void closeWipesTheKeys() {
        DerivedKeys keys = ClientKeyDerivation.derive("wipe me please".toCharArray(), salt(), new KdfParameters(1, 8192, 1));
        keys.close();
        assertEquals("A".repeat(43), keys.authKeyText()); // 32 zero bytes
        assertTrue(java.util.Arrays.equals(new byte[32], keys.encKeyCopy()));
    }

    @Test
    void saltMustBe16Bytes() {
        assertThrows(IllegalArgumentException.class,
                () -> ClientKeyDerivation.derive("pw".toCharArray(), new byte[15], new KdfParameters(1, 8192, 1)));
        assertThrows(IllegalArgumentException.class,
                () -> ClientKeyDerivation.derive("pw".toCharArray(), null, new KdfParameters(1, 8192, 1)));
    }

    @Test
    void startupSelfCheckPasses() {
        assertTrue(ClientKeyDerivation.selfCheck());
    }
}
