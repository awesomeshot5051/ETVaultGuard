package net.englandtechnologies.vaultApp.ui.account;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.passwords.PasswordPolicy;
import net.englandtechnologies.vaultApp.api.PasswordService;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;
import net.englandtechnologies.vaultApp.ui.widgets.PasswordStrengthIndicator;

import java.util.concurrent.CompletionException;

/**
 * The Change Password dialog, laid out like the original project's: old password, new password,
 * a strength meter and Submit. One addition: a repeat field for the new password, because there
 * is no recovery in this version and a typo would lock the user out.
 *
 * <p>In {@code forced} mode (the account is flagged must-change, for example a new account whose
 * password was set by an admin) the dialog cannot be dismissed. The only other way out is
 * Logout.</p>
 */
public final class ChangePasswordDialog {

    private final Window owner;
    private final Session session;
    private final PasswordService passwords;
    private final PasswordPolicy policy;
    private final boolean forced;
    private final Runnable onChanged;
    private final Runnable onLogout;
    private final Runnable onActive;

    /**
     * @param onChanged called on the FX thread after the password was changed
     * @param onLogout  called on the FX thread if the user chooses Logout in forced mode
     */
    public ChangePasswordDialog(Window owner, Session session, PasswordService passwords, PasswordPolicy policy, boolean forced,
                                Runnable onChanged, Runnable onLogout, Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.passwords = passwords;
        this.policy = policy;
        this.forced = forced;
        this.onChanged = onChanged;
        this.onLogout = onLogout;
        this.onActive = onActive;
    }

    public void showAndWait() {
        Stage stage = new Stage();
        stage.setTitle("Change Password");
        Icons.apply(stage);
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.initOwner(owner);

        Label oldLabel = new Label("Old Password:");
        PasswordField oldField = new PasswordField();
        oldField.getStyleClass().add("text-field");

        Label newLabel = new Label("New Password:");
        PasswordField newField = new PasswordField();
        newField.getStyleClass().add("text-field");

        PasswordStrengthIndicator strengthMeter = new PasswordStrengthIndicator();
        strengthMeter.bindToFields(newField);

        Label repeatLabel = new Label("Repeat New Password:");
        PasswordField repeatField = new PasswordField();
        repeatField.getStyleClass().add("text-field");

        Button submit = new Button("Submit");
        submit.getStyleClass().add("button");
        submit.setDefaultButton(true);

        submit.setOnAction(e -> {
            String oldText = oldField.getText();
            String newText = newField.getText();
            if (oldText.isEmpty()) {
                Alerts.error(stage, "Error", "Enter your old password.");
                return;
            }
            if (newText.equals(oldText)) {
                Alerts.error(stage, "Error", "New password cannot be the same as the old password.");
                return;
            }
            String problem = policy.check(session.user().username(), newText.toCharArray(),
                    repeatField.getText().toCharArray());
            if (problem != null) {
                Alerts.error(stage, "Error", problem);
                return;
            }
            char[] oldPassword = oldText.toCharArray();
            char[] newPassword = newText.toCharArray();
            oldField.clear();
            newField.clear();
            repeatField.clear();

            submit.setDisable(true);
            passwords.changePassword(session, oldPassword, newPassword).whenComplete((v, error) -> Platform.runLater(() -> {
                if (error == null) {
                    onChanged.run();
                    Alerts.info(stage, "Password Changed", "Your password was changed. Your other sessions were signed out.");
                    stage.close();
                    return;
                }
                submit.setDisable(false);
                Throwable cause = error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
                if (cause instanceof net.englandtechnologies.vaultApp.api.ApiException api
                        && api.kind() == net.englandtechnologies.vaultApp.api.ApiException.Kind.INVALID_CREDENTIALS) {
                    Alerts.error(stage, "Error", "The old password is not correct.");
                } else {
                    Alerts.error(stage, "Error", "Failed to change password.\n" + Messages.forAccountError(error));
                }
            }));
        });

        VBox layout = new VBox(10, oldLabel, oldField, newLabel, newField, strengthMeter, repeatLabel, repeatField, submit);
        if (forced) {
            Label notice = new Label("You must choose a new password before you continue.");
            notice.getStyleClass().add("error-label");
            notice.setMaxWidth(300);
            Button logout = new Button("Logout");
            logout.getStyleClass().add("button-cancel");
            logout.setOnAction(e -> {
                stage.close();
                onLogout.run();
            });
            layout.getChildren().addAll(logout);
            layout.getChildren().addFirst(notice);
            stage.setOnCloseRequest(e -> e.consume());
        }
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(20));
        layout.getStyleClass().add("form-container");

        Scene scene = new Scene(layout, 350, forced ? 500 : 420);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        stage.showAndWait();
    }
}
