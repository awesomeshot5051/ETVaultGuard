package net.englandtechnologies.vaultApp.ui;

import javafx.stage.Screen;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds the screen the operating system marks as primary. On Linux, JavaFX's {@link Screen#getPrimary()} is
 * simply the first monitor GTK lists, which need not be the one chosen as primary in the desktop settings,
 * so there the answer is read from {@code xrandr} and matched to a JavaFX screen by position.
 */
final class PrimaryScreen {

    private static final Pattern PRIMARY = Pattern.compile("^\\S+ connected primary (\\d+)x(\\d+)\\+(\\d+)\\+(\\d+)");

    private PrimaryScreen() {
    }

    static Screen get() {
        if (System.getProperty("os.name", "").toLowerCase().contains("linux")) {
            int[] origin = xrandrPrimaryOrigin();
            if (origin != null) {
                for (Screen screen : Screen.getScreens()) {
                    // JavaFX reports bounds in scaled units; xrandr in pixels.
                    int x = (int) Math.round(screen.getBounds().getMinX() * screen.getOutputScaleX());
                    int y = (int) Math.round(screen.getBounds().getMinY() * screen.getOutputScaleY());
                    if (x == origin[0] && y == origin[1]) {
                        return screen;
                    }
                }
            }
        }
        return Screen.getPrimary();
    }

    /** @return the {x, y} of the primary output, or null if it cannot be determined (no xrandr, Wayland, none marked) */
    private static int[] xrandrPrimaryOrigin() {
        try {
            Process process = new ProcessBuilder("xrandr", "--query").redirectErrorStream(true).start();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    Matcher m = PRIMARY.matcher(line);
                    if (m.find()) {
                        return new int[]{Integer.parseInt(m.group(3)), Integer.parseInt(m.group(4))};
                    }
                }
            }
            process.waitFor(2, TimeUnit.SECONDS);
        } catch (Exception e) {
            // Fall back to JavaFX's idea of the primary screen.
        }
        return null;
    }
}
