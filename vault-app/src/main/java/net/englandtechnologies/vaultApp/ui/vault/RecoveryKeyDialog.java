package net.englandtechnologies.vaultApp.ui.vault;

import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Shows a new recovery key once. It is the only way into the vault if the password is forgotten, and nobody can show it again (the server
 * holds only the slot it opens). So the window cannot be closed until the person has typed the last group of it back, which shows that
 * they have a copy that they can read.
 */
final class RecoveryKeyDialog {

    private RecoveryKeyDialog() {
    }

    static void showAndWait(Window owner, String keyText) {
        Stage dialog = new Stage();
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(owner);
        dialog.setTitle("Recovery Key");
        Icons.apply(dialog);

        Label title = new Label("Save Your Recovery Key");
        title.getStyleClass().add("login-title");
        Label note = new Label("If you forget your password, this key is the only way to open your vault. Write it down or print it and keep it "
                + "somewhere safe and separate from this computer (a password manager, or a paper in a safe place). Anyone who has it can open "
                + "your vault if they also have your files, so do not share it. It is not shown again, and making a new key makes this one "
                + "stop working.");
        note.setWrapText(true);
        note.setMaxWidth(440);
        note.getStyleClass().add("info-label");

        TextArea area = new TextArea(keyText);
        area.getStyleClass().add("text-area");
        area.setEditable(false);
        area.setWrapText(true);
        area.setPrefRowCount(3);
        area.setMaxWidth(440);
        area.setStyle("-fx-font-family: monospace; -fx-font-size: 16px; -fx-text-fill: #f0f0f0;");

        Button copy = new Button("Copy");
        copy.getStyleClass().add("button");
        copy.setOnAction(e -> {
            ClipboardContent content = new ClipboardContent();
            content.putString(keyText);
            Clipboard.getSystemClipboard().setContent(content);
            copy.setText("Copied");
        });
        Button save = new Button("Save as Text File...");
        save.getStyleClass().add("button");
        save.setOnAction(e -> saveToFile(dialog, keyText));

        String lastGroup = keyText.substring(keyText.lastIndexOf('-') + 1);
        Label confirmLabel = new Label("To confirm you have a copy, type the last group of the key (the four characters at the end):");
        confirmLabel.setWrapText(true);
        confirmLabel.setMaxWidth(440);
        TextField typed = new TextField();
        typed.setPromptText("Last group");
        typed.setMaxWidth(120);
        Button done = new Button("Done");
        done.getStyleClass().add("button");
        done.disableProperty().bind(javafx.beans.binding.Bindings.createBooleanBinding(
                () -> !normalize(typed.getText()).equals(lastGroup), typed.textProperty()));
        done.setOnAction(e -> dialog.close());
        // The window cannot be dismissed with the X before the copy is confirmed.
        dialog.setOnCloseRequest(e -> {
            if (done.isDisable()) {
                e.consume();
            }
        });

        HBox buttons = new HBox(10, copy, save);
        buttons.setAlignment(Pos.CENTER_LEFT);
        VBox box = new VBox(12, title, note, area, buttons, confirmLabel, typed, done);
        box.setPadding(new Insets(16));
        box.setAlignment(Pos.CENTER_LEFT);
        box.getStyleClass().add("form-container");
        Scene scene = new Scene(box);
        Styles.apply(scene, "Styles.css", "app.css");
        dialog.setScene(scene);
        dialog.setOnHidden(e -> area.clear());
        dialog.showAndWait();
    }

    /** Case, spaces and dashes are ignored, and O reads as 0 and I and L as 1, as when the key itself is typed. */
    static String normalize(String text) {
        StringBuilder out = new StringBuilder();
        for (char c : text.toCharArray()) {
            if (c == '-' || Character.isWhitespace(c)) {
                continue;
            }
            char u = Character.toUpperCase(c);
            out.append(u == 'O' ? '0' : (u == 'I' || u == 'L') ? '1' : u);
        }
        return out.toString();
    }

    private static void saveToFile(Stage owner, String keyText) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Save Recovery Key");
        chooser.setInitialFileName("ETVaultGuard-recovery-key.txt");
        File target = chooser.showSaveDialog(owner);
        if (target == null) {
            return;
        }
        try {
            String text = "ETVaultGuard recovery key\n\n" + keyText + "\n\nIt opens your vault if you forget your password. Keep it safe and private.\n";
            java.nio.file.Path path = target.toPath();
            Files.writeString(path, text, StandardCharsets.UTF_8);
            try {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
                // Not a POSIX file system.
            }
            Alerts.info(owner, "Recovery Key", "Saved. Move the file somewhere safe and separate from this computer. A copy kept next to your "
                    + "vault protects you from a forgotten password but not from someone who takes the computer.");
        } catch (IOException e) {
            Alerts.error(owner, "Recovery Key", "The file could not be saved.");
        }
    }
}
