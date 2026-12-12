package net.englandtechnologies.vaultApp.ui;

import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.layout.VBox;
import javafx.stage.Window;

import java.util.Optional;

/**
 * Asks for the password again before a sensitive change. The password is handed over as a char array that the
 * receiver wipes; nothing is kept here.
 */
public final class PasswordPrompt {

    private PasswordPrompt() {
    }

    /**
     * @param reason what the password is needed for, for example "Turn on the authenticator app."
     * @return the password, or empty if the person canceled or typed nothing
     */
    public static Optional<char[]> ask(Window owner, String reason) {
        Dialog<char[]> dialog = new Dialog<>();
        if (owner != null) {
            dialog.initOwner(owner);
        }
        dialog.setTitle("Confirm Your Password");
        dialog.setHeaderText(null);
        Label label = new Label(reason + "\nType your current password to continue.");
        label.setWrapText(true);
        label.setMaxWidth(340);
        PasswordField field = new PasswordField();
        field.setPromptText("Current password");
        VBox box = new VBox(10, label, field);
        dialog.getDialogPane().setContent(box);
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        dialog.setResultConverter(button -> button == ButtonType.OK ? field.getText().toCharArray() : null);
        dialog.setOnHidden(e -> field.clear());
        Alerts.style(dialog);
        dialog.setOnShown(e -> field.requestFocus());
        return dialog.showAndWait().filter(p -> p.length > 0);
    }
}
