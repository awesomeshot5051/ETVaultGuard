package net.englandtechnologies.vaultApp.ui.vault;

import net.englandtechnologies.crypto.vault.RecoveryKey;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/** The confirmation reads a typed group the way the key itself is read, so a person who types what they see on paper passes. */
class RecoveryKeyDialogTest {

    @Test
    void caseSpacesDashesAndLookAlikesAreIgnored() {
        assertEquals("01R1", RecoveryKeyDialog.normalize(" o1-r l "));
        assertEquals("ABCD", RecoveryKeyDialog.normalize("a b-c d\n"));
    }

    @Test
    void aWrongGroupDoesNotMatch() {
        try (RecoveryKey key = RecoveryKey.generate()) {
            String text = key.display();
            String last = text.substring(text.lastIndexOf('-') + 1);
            assertEquals(last, RecoveryKeyDialog.normalize(last.toLowerCase()));
            assertNotEquals(last, RecoveryKeyDialog.normalize(last.substring(1)));
            assertNotEquals(last, RecoveryKeyDialog.normalize(text.substring(0, 4)));
        }
    }
}
