package net.englandtechnologies.vaultApp.ui.vault;

import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.layout.VBox;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.ui.Alerts;

import java.util.Optional;

/**
 * Asks for the password that opens the vault, with a way out for a person who has forgotten it: "Use Recovery Key". The password is
 * handed over as a char array that the receiver wipes.
 */
final class UnlockPrompt {

    /** What the person chose: a password, or the wish to use the recovery key instead (the password is then null). */
    record Choice(char[] password, boolean useRecoveryKey) {
    }

    private UnlockPrompt() {
    }

    static Optional<Choice> ask(Window owner, String reason) {
        Dialog<Choice> dialog = new Dialog<>();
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
        dialog.getDialogPane().setContent(new VBox(10, label, field));
        ButtonType recovery = new ButtonType("Use Recovery Key...", ButtonBar.ButtonData.LEFT);
        dialog.getDialogPane().getButtonTypes().addAll(recovery, ButtonType.OK, ButtonType.CANCEL);
        dialog.setResultConverter(button -> {
            if (button == ButtonType.OK && !field.getText().isEmpty()) {
                return new Choice(field.getText().toCharArray(), false);
            }
            return button == recovery ? new Choice(null, true) : null;
        });
        dialog.setOnHidden(e -> field.clear());
        Alerts.style(dialog);
        dialog.setOnShown(e -> field.requestFocus());
        return dialog.showAndWait();
    }
}
