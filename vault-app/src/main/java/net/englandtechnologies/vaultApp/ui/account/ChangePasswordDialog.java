package net.englandtechnologies.vaultApp.ui.account;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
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

import java.util.List;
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
    private final EmailPlan emailPlan;
    private final EmailStep emailStep;
    private boolean changed;
    private String emailToSave;
    private char[] passwordForEmail;

    /**
     * What the first-login flow still needs about the email address.
     *
     * @param existingEmail the address on file, or null if there is none (then it is asked for)
     * @param needsVerifying the address on file is not confirmed yet
     * @param mailAvailable the server can mail the confirmation code
     */
    public record EmailPlan(String existingEmail, boolean needsVerifying, boolean mailAvailable) {
        boolean asksForAddress() {
            return existingEmail == null;
        }

        boolean needsStep() {
            return existingEmail == null || (needsVerifying && mailAvailable);
        }
    }

    /**
     * Runs the email step once this window has closed.
     */
    @FunctionalInterface
    public interface EmailStep {
        void start(String emailToSave, String existingEmail, char[] password, boolean mailAvailable);
    }

    /**
     * @param onChanged called on the FX thread after the password was changed
     * @param onLogout  called on the FX thread if the user chooses Logout in forced mode
     */
    public ChangePasswordDialog(Window owner, Session session, PasswordService passwords, PasswordPolicy policy, boolean forced,
                                Runnable onChanged, Runnable onLogout, Runnable onActive) {
        this(owner, session, passwords, policy, forced, onChanged, onLogout, onActive, null, null);
    }

    /**
     * @param emailPlan for the first sign-in of an account an administrator created: also asks for and confirms the
     *                  email address, as part of choosing the password. Null for an ordinary password change.
     * @param emailStep what to do with it after this window has closed
     */
    public ChangePasswordDialog(Window owner, Session session, PasswordService passwords, PasswordPolicy policy, boolean forced,
                                Runnable onChanged, Runnable onLogout, Runnable onActive, EmailPlan emailPlan, EmailStep emailStep) {
        this.emailPlan = emailPlan;
        this.emailStep = emailStep;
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

        // Shown only after the old password was refused: a vault whose password differs from the account's (after a reset) needs the recovery key.
        Label recoveryLabel = new Label("Recovery Key (only if your vault password is different):");
        recoveryLabel.setWrapText(true);
        recoveryLabel.setMaxWidth(300);
        TextField recoveryField = new TextField();
        recoveryField.getStyleClass().add("text-field");
        recoveryField.setPromptText("XXXX-XXXX-XXXX-...");
        for (javafx.scene.Node node : List.of(recoveryLabel, recoveryField)) {
            node.setVisible(false);
            node.setManaged(false);
        }

        Label emailLabel = new Label("Email:");
        TextField emailField = new TextField();
        emailField.getStyleClass().add("text-field");
        emailField.setPromptText("you@example.com");
        Label emailNote = new Label("We will mail a 6-digit code to confirm it exists.");
        emailNote.getStyleClass().add("info-label");
        emailNote.setWrapText(true);
        emailNote.setMaxWidth(300);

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
            String email = emailField.getText().trim();
            boolean askEmail = forced && emailPlan != null && emailPlan.asksForAddress();
            if (askEmail && !RegisterDialog.looksLikeEmail(email)) {
                Alerts.error(stage, "Email Address", "Enter a valid email address, for example you@example.com.");
                return;
            }
            char[] oldPassword = oldText.toCharArray();
            char[] newPassword = newText.toCharArray();
            String recoveryText = recoveryField.isVisible() ? recoveryField.getText().trim() : "";
            char[] keepForEmail = forced && emailPlan != null && emailPlan.needsStep() ? newText.toCharArray() : null;
            oldField.clear();
            newField.clear();
            repeatField.clear();

            submit.setDisable(true);
            passwords.changePassword(session, oldPassword, newPassword, recoveryText.isEmpty() ? null : recoveryText).whenComplete((v, error) -> Platform.runLater(() -> {
                if (error == null) {
                    changed = true;
                    passwordForEmail = keepForEmail;
                    emailToSave = askEmail ? email : null;
                    onChanged.run();
                    Alerts.info(stage, "Password Changed", "Your password was changed. Your other sessions were signed out.");
                    stage.close();
                    return;
                }
                submit.setDisable(false);
                if (keepForEmail != null) {
                    java.util.Arrays.fill(keepForEmail, '\0');
                }
                Throwable cause = error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
                if (cause instanceof net.englandtechnologies.crypto.vault.VaultException vault) {
                    Alerts.error(stage, "Recovery Key", switch (vault.kind()) {
                        case MALFORMED -> vault.getMessage();
                        case AUTHENTICATION_FAILED -> "That recovery key did not open the vault. It may be an older key that was replaced by a newer one.";
                        case UNSUPPORTED -> "This vault has no recovery key, or needs a newer version of the program.";
                    });
                } else if (cause instanceof net.englandtechnologies.vaultApp.api.SlotBackupFailedException) {
                    Alerts.error(stage, "Error", "A copy of the old key slots could not be saved, so nothing was changed.");
                } else if (cause instanceof net.englandtechnologies.vaultApp.api.ApiException api
                        && api.kind() == net.englandtechnologies.vaultApp.api.ApiException.Kind.INVALID_CREDENTIALS) {
                    Alerts.error(stage, "Error", "The old password is not correct.\n\nIf your vault uses a different password from your "
                            + "account (for example after your password was reset), enter your recovery key in the extra field and submit again.");
                    for (javafx.scene.Node node : List.of(recoveryLabel, recoveryField)) {
                        node.setVisible(true);
                        node.setManaged(true);
                    }
                    stage.sizeToScene();
                } else {
                    Alerts.error(stage, "Error", "Failed to change password.\n" + Messages.forAccountError(error));
                }
            }));
        });

        VBox layout = new VBox(10, oldLabel, oldField, newLabel, newField, strengthMeter, repeatLabel, repeatField, recoveryLabel, recoveryField,
                submit);
        if (forced && emailPlan != null && emailPlan.asksForAddress()) {
            layout.getChildren().addAll(layout.getChildren().indexOf(submit), List.of(emailLabel, emailField, emailNote));
        }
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

        Scene scene = new Scene(layout, 350, forced ? (emailPlan != null && emailPlan.asksForAddress() ? 640 : 500) : 420);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        stage.showAndWait();
        // Only now, with this window gone, may the email step open windows of its own.
        if (changed && passwordForEmail != null && emailStep != null) {
            char[] password = passwordForEmail;
            passwordForEmail = null;
            emailStep.start(emailToSave, emailPlan.existingEmail(), password, emailPlan.mailAvailable());
        }
    }
}
