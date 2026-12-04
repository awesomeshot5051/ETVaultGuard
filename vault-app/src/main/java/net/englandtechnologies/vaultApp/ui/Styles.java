package net.englandtechnologies.vaultApp.ui;

import javafx.scene.Scene;

import java.net.URL;
import java.util.Objects;

/**
 * Applies the project's existing stylesheets (copied unchanged from the old app) to a scene.
 */
public final class Styles {

    private Styles() {
    }

    /**
     * @param scene       the scene to style
     * @param stylesheets file names inside {@code /styles}, applied in order
     */
    public static void apply(Scene scene, String... stylesheets) {
        for (String name : stylesheets) {
            URL url = Objects.requireNonNull(Styles.class.getResource("/styles/" + name),
                    "Missing stylesheet " + name);
            scene.getStylesheets().add(url.toExternalForm());
        }
    }
}
