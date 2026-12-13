package net.englandtechnologies.vaultApp.vault;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * A text file as the built-in editor sees it: the text with plain {@code \n} line breaks, plus what is needed to write
 * it back exactly as it was (a byte order mark, and Windows {@code \r\n} or old Mac {@code \r} line endings), so
 * opening and saving a file never changes more than the person typed.
 *
 * <p>A file that is not valid UTF-8, or holds control characters that text files do not, is refused instead of being
 * shown as garbage and saved as damaged garbage.</p>
 */
public record TextDocument(String text, boolean byteOrderMark, String lineEnding) {

    private static final byte[] BOM = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};

    /** The file cannot be edited as text. The message is for the person. */
    public static final class NotTextException extends Exception {
        private static final long serialVersionUID = 1L;

        NotTextException(String message) {
            super(message, null, false, false);
        }
    }

    /**
     * @throws NotTextException if the bytes are not UTF-8 text
     */
    public static TextDocument decode(byte[] bytes) throws NotTextException {
        boolean bom = bytes.length >= 3 && bytes[0] == BOM[0] && bytes[1] == BOM[1] && bytes[2] == BOM[2];
        int start = bom ? 3 : 0;
        for (int i = start; i < bytes.length; i++) {
            int b = bytes[i] & 0xff;
            if (b == 0 || (b < 0x20 && b != '\n' && b != '\r' && b != '\t' && b != 0x0c && b != 0x1b)) {
                throw new NotTextException("This file does not look like text, so it cannot be edited here.");
            }
        }
        String raw;
        try {
            raw = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes, start, bytes.length - start)).toString();
        } catch (CharacterCodingException e) {
            throw new NotTextException("This file is not UTF-8 text, so it cannot be edited here without damaging it.");
        }
        // The line ending the file mostly uses. A file that mixes them is written back with the commonest one.
        int crlf = 0;
        int lf = 0;
        int cr = 0;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\r') {
                if (i + 1 < raw.length() && raw.charAt(i + 1) == '\n') {
                    crlf++;
                    i++;
                } else {
                    cr++;
                }
            } else if (c == '\n') {
                lf++;
            }
        }
        String ending = crlf > lf && crlf >= cr ? "\r\n" : cr > lf && cr > crlf ? "\r" : "\n";
        String text = raw.replace("\r\n", "\n").replace('\r', '\n');
        return new TextDocument(text, bom, ending);
    }

    /**
     * @return the bytes of the (edited) text, written the way the file was
     */
    public byte[] encode(String edited) {
        String out = lineEnding.equals("\n") ? edited : edited.replace("\n", lineEnding);
        byte[] body = out.getBytes(StandardCharsets.UTF_8);
        if (!byteOrderMark) {
            return body;
        }
        byte[] all = new byte[BOM.length + body.length];
        System.arraycopy(BOM, 0, all, 0, BOM.length);
        System.arraycopy(body, 0, all, BOM.length, body.length);
        return all;
    }
}
