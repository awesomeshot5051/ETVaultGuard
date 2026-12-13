package net.englandtechnologies.vaultApp.vault.stego;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.zip.CRC32;

/**
 * Hiding a message or a file inside a picture, or a message inside a text, so a casual look at it shows nothing.
 *
 * <p><b>This hides, it does not protect.</b> Anyone who knows to look can read the hidden part. What protects it is the
 * vault: the picture or text is stored encrypted like every other file, and the hidden part goes with it. If the file is
 * decrypted and shared, the hidden part goes along and is readable.</p>
 *
 * <p><b>In a picture.</b> The lowest bit of the red, green and blue value of each pixel carries one bit of the data, in
 * reading order, which changes no colour by more than 1 out of 255. The data is
 * {@code "ETST" | kind (1) | length (4) | CRC-32 of the payload (4) | payload}. The length and the checksum are how a
 * picture with nothing hidden is told apart from one with something: random pixels do not give a valid header. Kind 1 is
 * text (UTF-8). Kind 2 is a file: {@code name length (2) | name (UTF-8) | content}. One picture holds one thing; hiding
 * again replaces it. The picture is written as PNG, which keeps every pixel exactly. A JPEG cannot carry hidden data (it
 * changes pixels when saved), so a JPEG is converted to PNG first.</p>
 *
 * <p><b>In a text.</b> The message is written with characters that have no width (zero-width space for 0, zero-width
 * non-joiner for 1, between two zero-width joiners) and appended to the text.</p>
 *
 * <p>Nothing here reads more than the picture or text it is given, and every length read from a picture is checked
 * against the room the picture has before anything is allocated.</p>
 */
public final class Steganography {

    private static final byte[] MAGIC = "ETST".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER_BYTES = 4 + 1 + 4 + 4;
    private static final int KIND_TEXT = 1;
    private static final int KIND_FILE = 2;
    private static final char ZERO_0 = '​';
    private static final char ZERO_1 = '‌';
    private static final char ZERO_SIG = '‍';
    /** The most characters of hidden text a text file is asked to carry (each hidden byte costs 8 characters). */
    private static final int MAX_HIDDEN_TEXT_BYTES = 1 << 20;

    private Steganography() {
    }

    /** What was found in a picture. */
    public record Hidden(boolean isFile, String text, String fileName, byte[] data) {
        public static Hidden ofText(String text) {
            return new Hidden(false, text, null, null);
        }

        public static Hidden ofFile(String name, byte[] data) {
            return new Hidden(true, null, name, data);
        }
    }

    // ------------------------------------------------------------------ pictures

    /**
     * @return how many bytes of payload a picture can carry (three bits per pixel, less the header)
     */
    public static long capacityBytes(BufferedImage image) {
        long bits = (long) image.getWidth() * image.getHeight() * 3;
        return Math.max(0, bits / 8 - HEADER_BYTES);
    }

    /**
     * Reads a picture of any format Java can read.
     *
     * @throws IOException if the bytes are not a picture this program can read
     */
    public static BufferedImage readImage(byte[] bytes) throws IOException {
        BufferedImage image = ImageIO.read(new ByteArrayInputStream(bytes));
        if (image == null) {
            throw new IOException("This is not a picture the program can read.");
        }
        return toArgb(image);
    }

    /**
     * @return the picture as PNG bytes, which keep every pixel exactly
     */
    public static byte[] toPng(BufferedImage image) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (!ImageIO.write(image, "png", out)) {
            throw new IOException("The picture could not be written as PNG.");
        }
        return out.toByteArray();
    }

    /**
     * A copy with the same pixel values as 32-bit ARGB. Colour values are copied exactly (no colour conversion), which
     * matters because the hidden data lives in their lowest bits.
     */
    public static BufferedImage toArgb(BufferedImage source) {
        BufferedImage copy = new BufferedImage(source.getWidth(), source.getHeight(), BufferedImage.TYPE_INT_ARGB);
        for (int y = 0; y < source.getHeight(); y++) {
            for (int x = 0; x < source.getWidth(); x++) {
                copy.setRGB(x, y, source.getRGB(x, y));
            }
        }
        return copy;
    }

    /**
     * Hides text in a picture, replacing anything hidden in it before.
     *
     * @return a new picture (the argument is not changed)
     * @throws IllegalArgumentException if the picture is too small
     */
    public static BufferedImage hideText(BufferedImage cover, String text) {
        return embed(cover, KIND_TEXT, text.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Hides a file in a picture, replacing anything hidden in it before.
     *
     * @throws IllegalArgumentException if the picture is too small or the name is too long
     */
    public static BufferedImage hideFile(BufferedImage cover, String fileName, byte[] data) {
        byte[] name = fileName.getBytes(StandardCharsets.UTF_8);
        if (name.length > 0xFFFF) {
            throw new IllegalArgumentException("The file name is too long.");
        }
        ByteBuffer payload = ByteBuffer.allocate(2 + name.length + data.length);
        payload.putShort((short) name.length).put(name).put(data);
        return embed(cover, KIND_FILE, payload.array());
    }

    private static BufferedImage embed(BufferedImage cover, int kind, byte[] payload) {
        long capacity = capacityBytes(cover);
        if (payload.length > capacity) {
            throw new IllegalArgumentException("The picture is too small. It can hold " + capacity + " bytes and this needs "
                    + payload.length + ".");
        }
        CRC32 crc = new CRC32();
        crc.update(payload);
        ByteBuffer data = ByteBuffer.allocate(HEADER_BYTES + payload.length);
        data.put(MAGIC).put((byte) kind).putInt(payload.length).putInt((int) crc.getValue()).put(payload);
        byte[] bytes = data.array();

        BufferedImage image = toArgb(cover);
        int width = image.getWidth();
        long bit = 0;
        long total = (long) bytes.length * 8;
        for (int y = 0; y < image.getHeight() && bit < total; y++) {
            for (int x = 0; x < width && bit < total; x++) {
                int argb = image.getRGB(x, y);
                int shift = 16;
                int out = argb;
                for (int channel = 0; channel < 3 && bit < total; channel++, shift -= 8) {
                    int value = (bytes[(int) (bit >> 3)] >> (7 - (int) (bit & 7))) & 1;
                    out = (out & ~(1 << shift)) | (value << shift);
                    bit++;
                }
                image.setRGB(x, y, out);
            }
        }
        return image;
    }

    /**
     * Looks for hidden data. A picture with nothing hidden gives empty.
     */
    public static Optional<Hidden> reveal(BufferedImage image) {
        long available = (long) image.getWidth() * image.getHeight() * 3 / 8;
        if (available < HEADER_BYTES) {
            return Optional.empty();
        }
        byte[] header = readBytes(image, 0, HEADER_BYTES);
        ByteBuffer h = ByteBuffer.wrap(header);
        byte[] magic = new byte[4];
        h.get(magic);
        if (!java.util.Arrays.equals(magic, MAGIC)) {
            return Optional.empty();
        }
        int kind = h.get() & 0xff;
        int length = h.getInt();
        int expectedCrc = h.getInt();
        if ((kind != KIND_TEXT && kind != KIND_FILE) || length < 0 || length > available - HEADER_BYTES) {
            return Optional.empty();
        }
        byte[] payload = readBytes(image, HEADER_BYTES, length);
        CRC32 crc = new CRC32();
        crc.update(payload);
        if ((int) crc.getValue() != expectedCrc) {
            return Optional.empty();
        }
        if (kind == KIND_TEXT) {
            return Optional.of(Hidden.ofText(new String(payload, StandardCharsets.UTF_8)));
        }
        if (payload.length < 2) {
            return Optional.empty();
        }
        ByteBuffer p = ByteBuffer.wrap(payload);
        int nameLength = p.getShort() & 0xFFFF;
        if (nameLength > payload.length - 2) {
            return Optional.empty();
        }
        byte[] name = new byte[nameLength];
        p.get(name);
        byte[] content = new byte[p.remaining()];
        p.get(content);
        return Optional.of(Hidden.ofFile(new String(name, StandardCharsets.UTF_8), content));
    }

    /** Reads {@code count} bytes starting at a byte offset of the hidden stream. */
    private static byte[] readBytes(BufferedImage image, long startByte, int count) {
        byte[] result = new byte[count];
        int width = image.getWidth();
        long bit = startByte * 8;
        for (int i = 0; i < count; i++) {
            int value = 0;
            for (int b = 0; b < 8; b++, bit++) {
                long pixel = bit / 3;
                int channel = (int) (bit % 3);
                int argb = image.getRGB((int) (pixel % width), (int) (pixel / width));
                value = (value << 1) | ((argb >> (16 - 8 * channel)) & 1);
            }
            result[i] = (byte) value;
        }
        return result;
    }

    // ------------------------------------------------------------------ texts

    /**
     * Appends a hidden message to a text, replacing any message hidden in it before. An empty message just removes
     * what was hidden.
     */
    public static String hideInText(String cover, String secret) {
        String clean = stripHidden(cover);
        if (secret.isEmpty()) {
            return clean;
        }
        byte[] bytes = secret.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_HIDDEN_TEXT_BYTES) {
            throw new IllegalArgumentException("The hidden message is too long.");
        }
        StringBuilder block = new StringBuilder(bytes.length * 8 + 2);
        block.append(ZERO_SIG);
        for (byte b : bytes) {
            for (int i = 7; i >= 0; i--) {
                block.append(((b >> i) & 1) == 0 ? ZERO_0 : ZERO_1);
            }
        }
        block.append(ZERO_SIG);
        return clean + block;
    }

    /**
     * @return the message hidden in a text, or empty if there is none (or it is damaged)
     */
    public static Optional<String> revealFromText(String text) {
        int first = text.indexOf(ZERO_SIG);
        int last = text.lastIndexOf(ZERO_SIG);
        if (first < 0 || first == last) {
            return Optional.empty();
        }
        String block = text.substring(first + 1, last);
        if (block.length() % 8 != 0 || block.length() / 8 > MAX_HIDDEN_TEXT_BYTES) {
            return Optional.empty();
        }
        byte[] bytes = new byte[block.length() / 8];
        for (int i = 0; i < block.length(); i++) {
            char c = block.charAt(i);
            if (c != ZERO_0 && c != ZERO_1) {
                return Optional.empty();
            }
            if (c == ZERO_1) {
                bytes[i / 8] |= (byte) (1 << (7 - (i % 8)));
            }
        }
        return Optional.of(new String(bytes, StandardCharsets.UTF_8));
    }

    /**
     * @return the text without a hidden message. Text before and after the message is kept.
     */
    public static String stripHidden(String text) {
        int first = text.indexOf(ZERO_SIG);
        int last = text.lastIndexOf(ZERO_SIG);
        if (first < 0 || first == last) {
            return text;
        }
        return text.substring(0, first) + text.substring(last + 1);
    }
}
