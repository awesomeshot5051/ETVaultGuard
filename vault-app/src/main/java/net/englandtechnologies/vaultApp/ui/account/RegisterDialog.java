package net.englandtechnologies.vaultApp.ui.account;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.passwords.PasswordPolicy;
import net.englandtechnologies.vaultApp.api.AccountService;
import net.englandtechnologies.vaultApp.api.ApiModels.RegistrationInfo;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;
import net.englandtechnologies.vaultApp.ui.widgets.PasswordStrengthIndicator;

import java.util.function.BiConsumer;

/**
 * Create account, shown from the login screen when the server allows people to register. Laid out like
 * the Create User dialog (username, password with a strength meter and Show Password, full name) but
 * without group or status: a self-registered account is always a standard user. The password is typed
 * twice, because a typo here would lock the person out of a brand new account.
 *
 * <p>Like everything else, the password never leaves this computer: a key is derived from it and only
 * that is sent.</p>
 */
public final class RegisterDialog {

    private final Window owner;
    private final AccountService accounts;
    private final RegistrationInfo info;
    private final BiConsumer<String, String> onRegistered;

    /**
     * @param onRegistered called on the FX thread with the username and the result, ACTIVE or PENDING
     */
    public RegisterDialog(Window owner, AccountService accounts, RegistrationInfo info,
                          BiConsumer<String, String> onRegistered) {
        this.owner = owner;
        this.accounts = accounts;
        this.info = info;
        this.onRegistered = onRegistered;
    }

    /**
     * A first check so an obvious typo is caught before the request. The server checks again, and a mailed
     * code proves the address.
     */
    static boolean looksLikeEmail(String email) {
        int at = email.indexOf('@');
        return at > 0 && at == email.lastIndexOf('@') && email.indexOf('.', at) > at + 1
                && !email.endsWith(".") && email.chars().noneMatch(c -> Character.isWhitespace(c) || Character.isISOControl(c));
    }

    public void showAndWait() {
        Stage dialog = new Stage();
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(owner);
        dialog.setTitle("Create Account");
        Icons.apply(dialog);

        Label title = new Label("Create Account");
        title.getStyleClass().add("login-title");
        Label note = new Label(info.needsApproval()
                ? "An administrator must approve your account before you can sign in."
                : "You can sign in as soon as the account is created.");
        note.getStyleClass().add("info-label");
        note.setMaxWidth(340);

        TextField usernameField = new TextField();
        usernameField.getStyleClass().add("text-field");
        usernameField.setPromptText("For example alice");
        TextField nameField = new TextField();
        nameField.getStyleClass().add("text-field");
        TextField emailField = new TextField();
        emailField.getStyleClass().add("text-field");
        emailField.setPromptText("you@example.com");

        PasswordField passwordField = new PasswordField();
        passwordField.getStyleClass().add("text-field");
        TextField passwordText = new TextField();
        passwordText.getStyleClass().add("text-field");
        passwordText.setManaged(false);
        passwordText.setVisible(false);
        PasswordField confirmField = new PasswordField();
        confirmField.getStyleClass().add("text-field");

        PasswordStrengthIndicator meter = new PasswordStrengthIndicator();
        meter.bindToFields(passwordField, passwordText);

        CheckBox show = new CheckBox("Show Password");
        show.getStyleClass().add("checkbox");
        show.setOnAction(e -> {
            boolean on = show.isSelected();
            if (on) {
                passwordText.setText(passwordField.getText());
            } else {
                passwordField.setText(passwordText.getText());
            }
            passwordText.setVisible(on);
            passwordText.setManaged(on);
            passwordField.setVisible(!on);
            passwordField.setManaged(!on);
        });

        Button create = new Button("Create Account");
        create.getStyleClass().add("button");
        create.setDefaultButton(true);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("button-cancel");
        cancel.setOnAction(e -> dialog.close());

        create.setOnAction(e -> {
            String username = usernameField.getText().trim();
            String fullName = nameField.getText().trim();
            String email = emailField.getText().trim();
            String text = show.isSelected() ? passwordText.getText() : passwordField.getText();
            if (username.isEmpty() || fullName.isEmpty() || email.isEmpty() || text.isEmpty()) {
                Alerts.error(dialog, "Missing Fields", "All fields must be filled out.");
                return;
            }
            if (!looksLikeEmail(email)) {
                Alerts.error(dialog, "Email Address", "Enter a valid email address, for example you@example.com.");
                return;
            }
            PasswordPolicy policy = info.policy();
            String problem = policy.check(username, text.toCharArray(), confirmField.getText().toCharArray());
            if (problem != null) {
                Alerts.error(dialog, "Password Requirements", problem);
                return;
            }
            char[] password = text.toCharArray();
            passwordField.clear();
            passwordText.clear();
            confirmField.clear();

            create.setDisable(true);
            accounts.register(username, fullName, email, password).whenComplete((status, error) -> Platform.runLater(() -> {
                if (error == null) {
                    dialog.close();
                    onRegistered.accept(username, status);
                } else {
                    create.setDisable(false);
                    Alerts.error(dialog, "Could not create the account", Messages.forAccountError(error));
                }
            }));
        });

        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(10);
        grid.setAlignment(Pos.CENTER);
        int r = 0;
        grid.add(new Label("Username:"), 0, r);
        grid.add(usernameField, 1, r++);
        grid.add(new Label("Password:"), 0, r);
        grid.add(passwordField, 1, r);
        grid.add(passwordText, 1, r++);
        grid.add(meter, 1, r++);
        grid.add(show, 1, r++);
        grid.add(new Label("Repeat:"), 0, r);
        grid.add(confirmField, 1, r++);
        grid.add(new Label("Full Name:"), 0, r);
        grid.add(nameField, 1, r++);
        grid.add(new Label("Email:"), 0, r);
        grid.add(emailField, 1, r++);
        grid.add(create, 0, r);
        grid.add(cancel, 1, r);

        VBox layout = new VBox(12, title, note, grid);
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(20));
        layout.getStyleClass().add("form-container");
        Scene scene = new Scene(layout, 480, 580);
        Styles.apply(scene, "Styles.css", "app.css");
        dialog.setScene(scene);
        dialog.showAndWait();
    }
}
