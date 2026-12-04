package net.englandtechnologies.vaultApp.files;

import javafx.stage.DirectoryChooser;
import javafx.stage.Stage;

import java.io.File;
import java.nio.file.Paths;

/**
 * Manage Files and Folders: pick a folder, then analyse it in the folder scanner window (ported
 * from the original). Everything here happens on this computer; nothing goes to the server.
 */
public final class ManageFiles {

    private ManageFiles() {
    }

    /**
     * Asks for a folder and opens the scanner on it. Does nothing if the user cancels.
     *
     * @param owner the window the dialogs belong to
     */
    public static void launchFolderScanner(Stage owner) {
        DirectoryChooser chooser = new DirectoryChooser();
        chooser.setTitle("Select a folder to scan");
        chooser.setInitialDirectory(Paths.get(System.getProperty("user.home")).toFile());
        File folder = chooser.showDialog(owner);
        if (folder == null) {
            return;
        }
        Stage scannerStage = new Stage();
        scannerStage.initOwner(owner);
        new CustomMultiFileChooser(true, SELECTION_TYPE.FOLDER).show(scannerStage, folder.toPath());
        scannerStage.showAndWait();
    }
}
