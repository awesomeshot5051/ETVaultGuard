package net.englandtechnologies.vaultApp.vault.stego;

import net.englandtechnologies.vaultApp.vault.stego.Steganography.Hidden;
import org.junit.jupiter.api.Test;

import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Hiding things in pictures and texts, and the cases the old version got wrong: non-ASCII text, a picture that is too
 * small, a picture with nothing hidden, and one hidden thing replacing another.
 */
class SteganographyTest {

    private static BufferedImage noise(int w, int h, long seed) {
        Random random = new Random(seed);
        BufferedImage image = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                image.setRGB(x, y, (random.nextInt(256) << 24) | random.nextInt(0x1000000));
            }
        }
        return image;
    }

    private static boolean pixelsMatchExceptLowBits(BufferedImage a, BufferedImage b) {
        for (int y = 0; y < a.getHeight(); y++) {
            for (int x = 0; x < a.getWidth(); x++) {
                int p = a.getRGB(x, y);
                int q = b.getRGB(x, y);
                if (((p >>> 24) != (q >>> 24))
                        || Math.abs(((p >> 16) & 255) - ((q >> 16) & 255)) > 1
                        || Math.abs(((p >> 8) & 255) - ((q >> 8) & 255)) > 1
                        || Math.abs((p & 255) - (q & 255)) > 1) {
                    return false;
                }
            }
        }
        return true;
    }

    // ------------------------------------------------------------------ pictures

    @Test
    void textComesBackFromAPicture() {
        BufferedImage hidden = Steganography.hideText(noise(64, 64, 1), "meet me at the old bridge at 9");
        assertEquals(Hidden.ofText("meet me at the old bridge at 9"), Steganography.reveal(hidden).orElseThrow());
    }

    @Test
    void nonAsciiTextAndEmojiSurvive() {
        String text = "Ünïcödé ① 日本語 🔐 and a newline\nand a nul-free tab\t.";
        BufferedImage hidden = Steganography.hideText(noise(100, 100, 2), text);
        assertEquals(text, Steganography.reveal(hidden).orElseThrow().text());
    }

    @Test
    void anEmptyMessageIsAMessage() {
        assertEquals("", Steganography.reveal(Steganography.hideText(noise(32, 32, 3), "")).orElseThrow().text());
    }

    @Test
    void aFileComesBackWithItsNameAndEveryByte() {
        byte[] data = new byte[3000];
        new Random(4).nextBytes(data);
        BufferedImage hidden = Steganography.hideFile(noise(200, 200, 5), "taxes 2026 é.pdf", data);
        Hidden found = Steganography.reveal(hidden).orElseThrow();
        assertTrue(found.isFile());
        assertEquals("taxes 2026 é.pdf", found.fileName());
        assertArrayEquals(data, found.data());
    }

    @Test
    void anEmptyFileWorks() {
        Hidden found = Steganography.reveal(Steganography.hideFile(noise(32, 32, 6), "empty.bin", new byte[0])).orElseThrow();
        assertEquals("empty.bin", found.fileName());
        assertEquals(0, found.data().length);
    }

    @Test
    void thePictureLooksTheSameToTheEye() {
        BufferedImage cover = noise(80, 80, 7);
        BufferedImage hidden = Steganography.hideText(cover, "x".repeat(500));
        assertTrue(pixelsMatchExceptLowBits(cover, hidden), "no colour changes by more than 1 and alpha is untouched");
        assertNotEquals(cover.getRGB(0, 0), hidden.getRGB(0, 0) + 2, "sanity");
    }

    @Test
    void theOriginalPictureIsNotChanged() {
        BufferedImage cover = noise(40, 40, 8);
        int before = cover.getRGB(3, 3);
        Steganography.hideText(cover, "secret");
        assertEquals(before, cover.getRGB(3, 3));
    }

    @Test
    void theHiddenDataSurvivesBeingSavedAsPng() throws IOException {
        byte[] data = "payload through a PNG".getBytes(StandardCharsets.UTF_8);
        byte[] png = Steganography.toPng(Steganography.hideFile(noise(90, 90, 9), "a.txt", data));
        Hidden found = Steganography.reveal(Steganography.readImage(png)).orElseThrow();
        assertArrayEquals(data, found.data());
    }

    @Test
    void aPictureWithNothingHiddenSaysSoEvenWhenItIsNoise() {
        for (long seed = 0; seed < 50; seed++) {
            assertTrue(Steganography.reveal(noise(60, 60, seed)).isEmpty(), "seed " + seed);
        }
        assertTrue(Steganography.reveal(new BufferedImage(50, 50, BufferedImage.TYPE_INT_ARGB)).isEmpty(), "a blank picture");
    }

    @Test
    void aTinyPictureHasNothingToReveal() {
        assertTrue(Steganography.reveal(new BufferedImage(2, 2, BufferedImage.TYPE_INT_ARGB)).isEmpty());
    }

    @Test
    void hidingAgainReplacesWhatWasThere() {
        BufferedImage first = Steganography.hideText(noise(100, 100, 10), "the first message that is rather long indeed");
        BufferedImage second = Steganography.hideText(first, "short");
        assertEquals("short", Steganography.reveal(second).orElseThrow().text());
        BufferedImage file = Steganography.hideFile(second, "f.bin", new byte[]{1, 2, 3});
        assertTrue(Steganography.reveal(file).orElseThrow().isFile());
    }

    @Test
    void aPictureThatIsTooSmallSaysHowMuchItCanHold() {
        BufferedImage small = noise(10, 10, 11);
        long capacity = Steganography.capacityBytes(small);
        assertEquals(100 * 3 / 8 - 13, capacity);
        Steganography.hideText(small, "x".repeat((int) capacity)); // exactly full is fine
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Steganography.hideText(small, "x".repeat((int) capacity + 1)));
        assertTrue(e.getMessage().contains("" + capacity));
        assertThrows(IllegalArgumentException.class, () -> Steganography.hideFile(small, "n", new byte[1000]));
    }

    @Test
    void theFullestPictureStillReadsBack() {
        BufferedImage cover = noise(37, 29, 12);
        String message = "y".repeat((int) Steganography.capacityBytes(cover));
        assertEquals(message, Steganography.reveal(Steganography.hideText(cover, message)).orElseThrow().text());
    }

    @Test
    void aTooLongFileNameIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> Steganography.hideFile(noise(300, 300, 13), "n".repeat(70_000), new byte[0]));
    }

    @Test
    void aHostileHeaderCannotMakeTheReaderAllocateOrReadPastThePicture() {
        // A picture whose header claims 2 GB of payload: the claim is larger than the picture, so it is refused at once.
        BufferedImage image = noise(50, 50, 14);
        ByteBuffer header = ByteBuffer.allocate(13).put("ETST".getBytes()).put((byte) 1).putInt(Integer.MAX_VALUE).putInt(0);
        writeRaw(image, header.array());
        assertTrue(Steganography.reveal(image).isEmpty());
        // A claim that fits the picture but has the wrong checksum is refused too.
        ByteBuffer wrongCrc = ByteBuffer.allocate(13).put("ETST".getBytes()).put((byte) 1).putInt(20).putInt(12345);
        writeRaw(image, wrongCrc.array());
        assertTrue(Steganography.reveal(image).isEmpty());
        // An unknown kind.
        ByteBuffer kind = ByteBuffer.allocate(13).put("ETST".getBytes()).put((byte) 9).putInt(0).putInt(0);
        writeRaw(image, kind.array());
        assertTrue(Steganography.reveal(image).isEmpty());
    }

    @Test
    void aFilePayloadWithAnImpossibleNameLengthIsRefused() {
        BufferedImage image = noise(50, 50, 15);
        byte[] payload = {(byte) 0xFF, (byte) 0xFF, 1, 2, 3};
        java.util.zip.CRC32 crc = new java.util.zip.CRC32();
        crc.update(payload);
        ByteBuffer all = ByteBuffer.allocate(13 + payload.length).put("ETST".getBytes()).put((byte) 2).putInt(payload.length)
                .putInt((int) crc.getValue()).put(payload);
        writeRaw(image, all.array());
        assertTrue(Steganography.reveal(image).isEmpty());
    }

    @Test
    void imagesWithTransparencyKeepTheirAlpha() {
        BufferedImage cover = new BufferedImage(40, 40, BufferedImage.TYPE_INT_ARGB);
        for (int y = 0; y < 40; y++) {
            for (int x = 0; x < 40; x++) {
                cover.setRGB(x, y, ((x * 6) << 24) | 0x123456);
            }
        }
        BufferedImage hidden = Steganography.hideText(cover, "under alpha");
        for (int x = 0; x < 40; x++) {
            assertEquals(cover.getRGB(x, 0) >>> 24, hidden.getRGB(x, 0) >>> 24);
        }
        assertEquals("under alpha", Steganography.reveal(hidden).orElseThrow().text());
    }

    @Test
    void somethingThatIsNotAPictureIsRefusedWithAClearError() {
        assertThrows(IOException.class, () -> Steganography.readImage("just text".getBytes()));
        assertThrows(IOException.class, () -> Steganography.readImage(new byte[0]));
    }

    /** Writes bytes into a picture's low bits the way the program does, without any of its checks. */
    private static void writeRaw(BufferedImage image, byte[] bytes) {
        long bit = 0;
        long total = (long) bytes.length * 8;
        for (int y = 0; y < image.getHeight() && bit < total; y++) {
            for (int x = 0; x < image.getWidth() && bit < total; x++) {
                int argb = image.getRGB(x, y);
                int shift = 16;
                for (int channel = 0; channel < 3 && bit < total; channel++, shift -= 8) {
                    int value = (bytes[(int) (bit >> 3)] >> (7 - (int) (bit & 7))) & 1;
                    argb = (argb & ~(1 << shift)) | (value << shift);
                    bit++;
                }
                image.setRGB(x, y, argb);
            }
        }
    }

    // ------------------------------------------------------------------ texts

    @Test
    void aMessageHiddenInTextComesBackAndTheTextLooksUnchanged() {
        String cover = "Meeting notes\nNothing to see here.";
        String hidden = Steganography.hideInText(cover, "the real notes ü 🔐");
        assertEquals("the real notes ü 🔐", Steganography.revealFromText(hidden).orElseThrow());
        assertEquals(cover, Steganography.stripHidden(hidden));
        assertTrue(hidden.startsWith(cover));
        assertFalse(hidden.replaceAll("[​‌‍]", "").length() != cover.length());
    }

    @Test
    void hidingAgainReplacesTheMessageInAText() {
        String once = Steganography.hideInText("cover", "first");
        String twice = Steganography.hideInText(once, "second");
        assertEquals("second", Steganography.revealFromText(twice).orElseThrow());
        assertEquals("cover", Steganography.stripHidden(twice));
    }

    @Test
    void anEmptyMessageRemovesWhatWasHidden() {
        String hidden = Steganography.hideInText("cover", "first");
        assertEquals("cover", Steganography.hideInText(hidden, ""));
        assertTrue(Steganography.revealFromText("cover").isEmpty());
    }

    @Test
    void textAroundTheHiddenBlockIsKept() {
        String hidden = Steganography.hideInText("before", "msg");
        String edited = hidden + "\nand this was typed afterwards";
        assertEquals("msg", Steganography.revealFromText(edited).orElseThrow());
        assertEquals("before\nand this was typed afterwards", Steganography.stripHidden(edited));
    }

    @Test
    void aDamagedHiddenBlockIsNotMistakenForAMessage() {
        assertTrue(Steganography.revealFromText("a‍x​‌b‍").isEmpty(), "not made of the two marks only");
        assertTrue(Steganography.revealFromText("a‍​‌‍").isEmpty(), "not a whole number of bytes");
        assertTrue(Steganography.revealFromText("a‍no closing mark").isEmpty());
        assertEquals("a‍no closing mark", Steganography.stripHidden("a‍no closing mark"));
    }

    @Test
    void anUnusuallyLongHiddenBlockIsRefusedNotDecoded() {
        String huge = "‍" + "​".repeat(8 * ((1 << 20) + 8)) + "‍";
        assertEquals(Optional.empty(), Steganography.revealFromText(huge));
        assertThrows(IllegalArgumentException.class, () -> Steganography.hideInText("x", "y".repeat((1 << 20) + 1)));
    }
}
