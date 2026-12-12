package net.englandtechnologies.vaultApp.ui.account;

import com.google.zxing.common.BitMatrix;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class QrAndEmailCheckTest {

    @Test
    void anAuthenticatorAddressBecomesASquareQrCodeWithAQuietZone() {
        BitMatrix m = QrCode.matrix("otpauth://totp/ETVaultGuard:bob?secret=JBSWY3DPEHPK3PXP&issuer=ETVaultGuard", 220);
        assertNotNull(m);
        assertEquals(m.getWidth(), m.getHeight());
        assertTrue(m.getWidth() >= 220);
        boolean anyDark = false;
        for (int x = 0; x < m.getWidth(); x++) {
            assertFalse(m.get(x, 0), "the top row is the quiet zone");
            for (int y = 0; y < m.getHeight(); y++) {
                anyDark |= m.get(x, y);
            }
        }
        assertTrue(anyDark);
    }

    @ParameterizedTest
    @ValueSource(strings = {"a@b.co", "first.last+tag@mail.example.org"})
    void plausibleAddressesPass(String email) {
        assertTrue(RegisterDialog.looksLikeEmail(email));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "plain", "@example.com", "a@", "a@b", "a@@b.com", "a b@c.com", "a@b.com.", "a@.com"})
    void obviousTyposAreCaught(String email) {
        assertFalse(RegisterDialog.looksLikeEmail(email), email);
    }
}
