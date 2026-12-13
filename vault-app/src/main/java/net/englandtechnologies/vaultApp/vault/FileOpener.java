package net.englandtechnologies.vaultApp.vault;

import java.io.IOException;
import java.nio.file.Path;

/**
 * Opens a file in the program the operating system associates with it. It is an interface so the vault's editing
 * logic can be tested without launching anything.
 */
public interface FileOpener {

    /**
     * Starts the other program on the file and returns at once; it does not wait for the program to close.
     *
     * @throws IOException if nothing could be started
     */
    void open(Path file) throws IOException;
}
