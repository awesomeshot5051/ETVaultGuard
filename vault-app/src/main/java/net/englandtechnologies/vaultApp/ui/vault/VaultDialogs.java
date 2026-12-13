package net.englandtechnologies.vaultApp.ui.vault;

import javafx.geometry.Insets;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.layout.GridPane;
import javafx.stage.Window;
import net.englandtechnologies.crypto.vault.VaultEntry;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.vault.FileTemplates;
import net.englandtechnologies.vaultApp.vault.VaultStore;

import java.util.List;
import java.util.Optional;

/**
 * The small questions the vault window asks.
 */
final class VaultDialogs {

    private VaultDialogs() {
    }

    /** A single line of text, for a new folder's name or a rename. */
    static Optional<String> askName(Window owner, String title, String header, String initial) {
        TextInputDialog dialog = new TextInputDialog(initial);
        dialog.initOwner(owner);
        dialog.setTitle(title);
        dialog.setHeaderText(header);
        dialog.setContentText("Name:");
        Alerts.style(dialog);
        return dialog.showAndWait().map(String::trim).filter(s -> !s.isEmpty());
    }

    /**
     * Asks what kind of file to make and what to call it. A name typed without an extension gets the chosen kind's.
     *
     * @return the file name to create
     */
    static Optional<String> newFile(Window owner) {
        Dialog<String> dialog = new Dialog<>();
        dialog.initOwner(owner);
        dialog.setTitle("New File");
        dialog.setHeaderText("Make a new file in this folder");
        TextField name = new TextField();
        name.setPromptText("Name");
        ComboBox<FileTemplates.Kind> kind = new ComboBox<>();
        kind.getItems().addAll(FileTemplates.kinds());
        kind.getSelectionModel().selectFirst();
        kind.setConverter(new javafx.util.StringConverter<>() {
            @Override
            public String toString(FileTemplates.Kind k) {
                return k == null ? "" : k.label() + " (" + k.extension() + ")";
            }

            @Override
            public FileTemplates.Kind fromString(String text) {
                return null;
            }
        });
        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(10);
        grid.setPadding(new Insets(10));
        grid.addRow(0, new Label("Name:"), name);
        grid.addRow(1, new Label("Type:"), kind);
        dialog.getDialogPane().setContent(grid);
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        dialog.setResultConverter(button -> {
            if (button != ButtonType.OK) {
                return null;
            }
            String typed = name.getText().trim();
            if (typed.isEmpty()) {
                return null;
            }
            boolean hasExtension = typed.lastIndexOf('.') > 0 && typed.lastIndexOf('.') < typed.length() - 1;
            return hasExtension ? typed : typed + kind.getValue().extension();
        });
        Alerts.style(dialog);
        dialog.setOnShown(e -> name.requestFocus());
        return dialog.showAndWait();
    }

    /**
     * After files were encrypted: offers to delete the plaintext originals, and says plainly what that does and does
     * not do.
     */
    static boolean deleteOriginals(Window owner, int count) {
        return Alerts.confirm(owner, "Delete the Originals?",
                "Delete the " + (count == 1 ? "original" : count + " originals") + " you just encrypted?",
                "The files are now in the vault. The originals are still on your computer as plain, readable files.\n\n"
                        + "If you choose Yes, each original is overwritten once and then deleted. Be aware that overwriting "
                        + "is not reliable on SSDs, on journaling or copy-on-write file systems (most modern ones), or "
                        + "for copies in backups or cloud folders. Full-disk encryption is the real protection for files "
                        + "that were ever stored unencrypted.\n\nThis cannot be undone.");
    }

    /** What a properties window says about an item. */
    static void properties(Window owner, VaultStore store, VaultEntry e, boolean missing) {
        StringBuilder b = new StringBuilder();
        b.append("Name: ").append(e.name()).append('\n');
        b.append("Type: ").append(e.isFolder() ? "Folder" : (e.mimeType().isEmpty() ? "File" : e.mimeType())).append('\n');
        StringBuilder where = new StringBuilder("Vault");
        for (VaultEntry parent : store.path(e.parentId())) {
            where.append(" / ").append(parent.name());
        }
        b.append("Location: ").append(where).append('\n');
        if (e.isFolder()) {
            b.append("Items inside: ").append(store.children(e.id()).size()).append('\n');
        } else {
            b.append("Size: ").append(Format.size(e.size())).append(" (").append(e.size()).append(" bytes)\n");
        }
        b.append("Modified: ").append(Format.time(e.modifiedMillis())).append('\n');
        if (e.isTrashed()) {
            b.append("In the trash since: ").append(Format.time(e.trashedAtMillis())).append('\n');
        }
        if (missing) {
            b.append("\nThe stored file is missing from the vault folder.\n");
        }
        Alerts.info(owner, "Properties", b.toString());
    }

    static void listProblems(Window owner, String title, String lead, List<String> problems) {
        StringBuilder b = new StringBuilder(lead).append("\n");
        int shown = 0;
        for (String p : problems) {
            if (shown++ == 12) {
                b.append("\n...and ").append(problems.size() - 12).append(" more.");
                break;
            }
            b.append("\n").append(p);
        }
        Alerts.warning(owner, title, b.toString());
    }
}
