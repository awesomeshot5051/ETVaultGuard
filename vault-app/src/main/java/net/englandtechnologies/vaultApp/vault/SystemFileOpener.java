package net.englandtechnologies.vaultApp.vault;

import java.awt.Desktop;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Locale;

/**
 * The real {@link FileOpener}. As in the older versions of the program: on Linux it runs {@code xdg-open} (the AWT
 * desktop support conflicts with JavaFX's GTK there), and on Windows and macOS it uses the AWT desktop.
 */
public final class SystemFileOpener implements FileOpener {

    @Override
    public void open(Path file) throws IOException {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("linux") || os.contains("bsd")) {
            new ProcessBuilder("xdg-open", file.toAbsolutePath().toString())
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            return;
        }
        if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.OPEN)) {
            Desktop.getDesktop().open(file.toFile());
            return;
        }
        throw new IOException("This system cannot open files from the program.");
    }
}
