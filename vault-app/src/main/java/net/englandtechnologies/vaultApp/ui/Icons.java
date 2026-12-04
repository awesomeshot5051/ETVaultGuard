package net.englandtechnologies.vaultApp.ui;

import javafx.scene.image.Image;
import javafx.stage.Stage;
import net.englandtechnologies.utilities.logs.logger;

import java.net.URL;

/**
 * The application icon (ported from the original IconFinder). Loaded once; if it is missing the
 * windows simply have no icon.
 */
public final class Icons {

    private static final String PATH = "/icon/ETIcon.jpg";
    private static Image cached;
    private static boolean tried;

    private Icons() {
    }

    /**
     * @return the icon, or null if it cannot be found
     */
    public static synchronized Image find() {
        if (!tried) {
            tried = true;
            URL url = Icons.class.getResource(PATH);
            if (url == null) {
                logger.getLogger().warning("Icon not found on the classpath: " + PATH);
            } else {
                cached = new Image(url.toExternalForm());
            }
        }
        return cached;
    }

    /**
     * Puts the icon on a window (once).
     */
    public static void apply(Stage stage) {
        Image icon = find();
        if (icon != null && stage.getIcons().isEmpty()) {
            stage.getIcons().add(icon);
        }
    }
}
