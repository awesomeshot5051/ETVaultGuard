package net.englandtechnologies.vaultApp.ui.account;

import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.util.List;

/**
 * Shows the recovery codes once. They are the way back in when the phone is lost, so the window does not let
 * go until the person confirms they have saved them. The server keeps only hashes and cannot show them again.
 */
public final class RecoveryCodesDialog {

    private RecoveryCodesDialog() {
    }

    public static void showAndWait(Window owner, List<String> codes) {
        Stage dialog = new Stage();
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(owner);
        dialog.setTitle("Recovery Codes");
        Icons.apply(dialog);

        Label title = new Label("Save Your Recovery Codes");
        title.getStyleClass().add("login-title");
        Label note = new Label("If you lose your phone or passkey, one of these codes lets you sign in. Each works only "
                + "once. Keep them somewhere safe and separate from this computer (a password manager or a printout). "
                + "They are not shown again.");
        note.setWrapText(true);
        note.setMaxWidth(400);
        note.getStyleClass().add("info-label");

        TextArea area = new TextArea(String.join("\n", codes));
        area.getStyleClass().add("text-area");
        area.setEditable(false);
        area.setPrefRowCount(Math.max(4, codes.size()));
        area.setMaxWidth(260);
        area.setStyle("-fx-font-family: monospace; -fx-font-size: 15px; -fx-text-fill: #f0f0f0;");

        Button copy = new Button("Copy");
        copy.getStyleClass().add("button");
        copy.setOnAction(e -> {
            ClipboardContent content = new ClipboardContent();
            content.putString(String.join("\n", codes));
            Clipboard.getSystemClipboard().setContent(content);
            copy.setText("Copied");
        });
        CheckBox saved = new CheckBox("I have saved these codes");
        Button close = new Button("Done");
        close.getStyleClass().add("button");
        close.disableProperty().bind(saved.selectedProperty().not());
        close.setOnAction(e -> dialog.close());
        // The window cannot be dismissed with the X before the codes are confirmed.
        dialog.setOnCloseRequest(e -> {
            if (!saved.isSelected()) {
                e.consume();
            }
        });

        HBox buttons = new HBox(10, copy, close);
        buttons.setAlignment(Pos.CENTER);
        VBox layout = new VBox(12, title, note, area, saved, buttons);
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(24));
        layout.getStyleClass().add("form-container");
        Scene scene = new Scene(layout, 460, 520);
        Styles.apply(scene, "Styles.css", "app.css");
        dialog.setScene(scene);
        dialog.setOnHidden(e -> area.clear());
        dialog.showAndWait();
    }
}
