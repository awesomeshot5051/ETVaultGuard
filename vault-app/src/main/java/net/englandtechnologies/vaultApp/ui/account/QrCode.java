package net.englandtechnologies.vaultApp.ui.account;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import javafx.scene.image.Image;
import javafx.scene.image.PixelWriter;
import javafx.scene.image.WritableImage;
import javafx.scene.paint.Color;

import java.util.Map;

/**
 * Draws a QR code. Black modules on white with a quiet zone, because authenticator apps need the contrast
 * whatever the application's theme is.
 */
final class QrCode {

    private QrCode() {
    }

    /**
     * @return the code as an image of {@code size} by {@code size} pixels, or null if the text cannot be encoded
     */
    static Image of(String text, int size) {
        BitMatrix matrix = matrix(text, size);
        if (matrix == null) {
            return null;
        }
        WritableImage image = new WritableImage(matrix.getWidth(), matrix.getHeight());
        PixelWriter pixels = image.getPixelWriter();
        for (int y = 0; y < matrix.getHeight(); y++) {
            for (int x = 0; x < matrix.getWidth(); x++) {
                pixels.setColor(x, y, matrix.get(x, y) ? Color.BLACK : Color.WHITE);
            }
        }
        return image;
    }

    /**
     * The bit matrix, separate from the image so it can be tested without JavaFX.
     */
    static BitMatrix matrix(String text, int size) {
        try {
            return new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size,
                    Map.of(EncodeHintType.MARGIN, 2, EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M));
        } catch (WriterException | IllegalArgumentException e) {
            return null;
        }
    }
}
