package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.vaultApp.vault.TextDocument.NotTextException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Opening and saving a text file must not change more than the person typed.
 */
class TextDocumentTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void plainTextRoundTripsExactly() throws NotTextException {
        byte[] original = bytes("line one\nline two\nü 日本 🔐\n");
        TextDocument doc = TextDocument.decode(original);
        assertEquals("line one\nline two\nü 日本 🔐\n", doc.text());
        assertArrayEquals(original, doc.encode(doc.text()));
    }

    @Test
    void windowsLineEndingsAreKept() throws NotTextException {
        byte[] original = bytes("one\r\ntwo\r\nthree");
        TextDocument doc = TextDocument.decode(original);
        assertEquals("one\ntwo\nthree", doc.text(), "the editor works with plain line breaks");
        assertEquals("\r\n", doc.lineEnding());
        assertArrayEquals(original, doc.encode(doc.text()));
        assertArrayEquals(bytes("one\r\nTWO\r\nthree"), doc.encode("one\nTWO\nthree"));
    }

    @Test
    void oldMacLineEndingsAreKept() throws NotTextException {
        byte[] original = bytes("one\rtwo\rthree");
        TextDocument doc = TextDocument.decode(original);
        assertEquals("\r", doc.lineEnding());
        assertArrayEquals(original, doc.encode(doc.text()));
    }

    @Test
    void aFileWithNoLineBreaksUsesLineFeedForNewOnes() throws NotTextException {
        TextDocument doc = TextDocument.decode(bytes("just one line"));
        assertEquals("\n", doc.lineEnding());
        assertArrayEquals(bytes("a\nb"), doc.encode("a\nb"));
    }

    @Test
    void aMixedFileIsWrittenBackWithItsCommonestEnding() throws NotTextException {
        TextDocument doc = TextDocument.decode(bytes("a\r\nb\r\nc\nd\r\ne"));
        assertEquals("\r\n", doc.lineEnding());
        TextDocument unix = TextDocument.decode(bytes("a\nb\nc\r\nd"));
        assertEquals("\n", unix.lineEnding());
    }

    @Test
    void aByteOrderMarkIsKept() throws NotTextException {
        byte[] original = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, 'h', 'i', '\n'};
        TextDocument doc = TextDocument.decode(original);
        assertTrue(doc.byteOrderMark());
        assertEquals("hi\n", doc.text(), "the mark is not part of the text");
        assertArrayEquals(original, doc.encode(doc.text()));
        assertFalse(TextDocument.decode(bytes("hi")).byteOrderMark());
    }

    @Test
    void anEmptyFileIsEditable() throws NotTextException {
        TextDocument doc = TextDocument.decode(new byte[0]);
        assertEquals("", doc.text());
        assertArrayEquals(bytes("typed"), doc.encode("typed"));
    }

    @Test
    void tabsAndFormFeedsAreNormalInText() throws NotTextException {
        assertEquals("a\tb\fc", TextDocument.decode(bytes("a\tb\fc")).text());
    }

    @Test
    void binaryDataIsRefusedInsteadOfBeingShownAsGarbage() {
        assertThrows(NotTextException.class, () -> TextDocument.decode(new byte[]{'P', 'K', 3, 4, 0, 0, 1}));
        byte[] random = new byte[2000];
        new Random(5).nextBytes(random);
        assertThrows(NotTextException.class, () -> TextDocument.decode(random));
    }

    @Test
    void textThatIsNotUtf8IsRefusedBecauseSavingWouldDamageIt() {
        byte[] latin1 = "café".getBytes(StandardCharsets.ISO_8859_1);
        NotTextException e = assertThrows(NotTextException.class, () -> TextDocument.decode(latin1));
        assertTrue(e.getMessage().contains("UTF-8"));
    }
}
