package net.englandtechnologies.vaultApp.ui.account;

import javafx.animation.PauseTransition;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import javafx.util.Duration;
import net.englandtechnologies.passwords.PasswordGenerator;
import net.englandtechnologies.passwords.PasswordPolicy;
import net.englandtechnologies.vaultApp.api.AccountService;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

/**
 * The Create User dialog: username, full name, group type and status, as in the original project.
 *
 * <p>The password is not typed. A random temporary password that satisfies the password policy is
 * generated (securely random, see {@link PasswordGenerator}) and shown with a Copy button, so the admin can pass
 * it to the new user. New is for another one. The user is made to change it at their first sign in. After the
 * account is created the password stays on screen so it can still be copied; it is not shown anywhere else
 * and the server never receives it (only a key derived from it).</p>
 *
 * <p>Copying puts the password on the system clipboard and removes it again after
 * {@value #CLIPBOARD_SECONDS} seconds if nothing else was copied in the meantime.</p>
 *
 * <p>Differences that follow from the new design: there is no SuperAdmin choice (the one SuperAdmin is created
 * on the server), "Admin" is offered only to admins and the SuperAdmin (the server enforces this too).</p>
 */
public final class CreateUserDialog {

    static final int CLIPBOARD_SECONDS = 60;
    private static final String STANDARD = "Standard";
    private static final String ADMIN = "Admin";

    private final Window owner;
    private final Session session;
    private final AccountService accounts;
    private final PasswordPolicy policy;
    private final Runnable onActive;

    public CreateUserDialog(Window owner, Session session, AccountService accounts, PasswordPolicy policy,
                            Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.accounts = accounts;
        this.policy = policy;
        this.onActive = onActive;
    }

    /**
     * Shows the dialog and returns when it is closed.
     */
    public void showAndWait() {
        Stage dialog = new Stage();
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(owner);
        dialog.setTitle("Create New User");
        Icons.apply(dialog);

        GridPane grid = new GridPane();
        grid.setPadding(new Insets(20));
        grid.setVgap(10);
        grid.setHgap(10);
        grid.setAlignment(Pos.CENTER);
        grid.getStyleClass().add("form-container");

        TextField usernameField = new TextField();
        usernameField.getStyleClass().add("text-field");
        TextField nameField = new TextField();
        nameField.getStyleClass().add("text-field");
        TextField emailField = new TextField();
        emailField.getStyleClass().add("text-field");
        emailField.setPromptText("optional");

        ComboBox<String> groupBox = new ComboBox<>();
        groupBox.getStyleClass().add("combo-box");
        groupBox.getItems().add(STANDARD);
        if (session.user().role().isAdmin()) {
            groupBox.getItems().add(ADMIN);
        }
        groupBox.setValue(STANDARD);

        ComboBox<String> statusBox = new ComboBox<>();
        statusBox.getStyleClass().add("combo-box");
        statusBox.getItems().addAll("Enabled", "Disabled");
        statusBox.setValue("Enabled");

        // The generated password: read only, so it cannot be changed by accident, but selectable.
        TextField passwordField = new TextField();
        passwordField.getStyleClass().add("text-field");
        passwordField.setEditable(false);
        passwordField.setPrefColumnCount(20);
        passwordField.setStyle("-fx-font-family: monospace; -fx-font-size: 15px;");
        passwordField.textProperty().addListener((o, a, b) -> passwordField.setPrefColumnCount(Math.max(20, Math.min(40, b.length() + 2))));
        passwordField.setText(generate());
        Button copy = new Button("Copy");
        copy.getStyleClass().add("button");
        Button regenerate = new Button("New");
        regenerate.getStyleClass().add("button");
        regenerate.setOnAction(e -> passwordField.setText(generate()));
        copy.setOnAction(e -> copyToClipboard(passwordField.getText(), copy));
        HBox passwordRow = new HBox(8, passwordField, copy, regenerate);
        passwordRow.setAlignment(Pos.CENTER_LEFT);

        Label note = new Label("Give this password to the new user. They must change it the first time they sign in.");
        note.getStyleClass().add("info-label");
        note.setMaxWidth(420);
        Label result = new Label();
        result.getStyleClass().add("info-label");
        result.setMaxWidth(420);
        result.setVisible(false);
        result.setManaged(false);

        Button createButton = new Button("Create User");
        createButton.getStyleClass().add("button");
        Button closeButton = new Button("Cancel");
        closeButton.getStyleClass().add("button-cancel");
        closeButton.setOnAction(e -> dialog.close());

        createButton.setOnAction(e -> {
            String username = usernameField.getText().trim();
            String fullName = nameField.getText().trim();
            String passwordText = passwordField.getText();
            if (username.isEmpty() || fullName.isEmpty()) {
                Alerts.error(dialog, "Missing Fields", "Username and full name must be filled out.");
                return;
            }
            String problem = policy.check(username, passwordText.toCharArray(), null);
            if (problem != null) {
                // Only possible if the policy changed while the dialog was open: make a fresh one.
                passwordField.setText(generate());
                Alerts.error(dialog, "Password Requirements", problem + "\nA new password was generated. Try again.");
                return;
            }
            String email = emailField.getText().trim();
            if (!email.isEmpty() && !RegisterDialog.looksLikeEmail(email)) {
                Alerts.error(dialog, "Email Address", "That does not look like an email address. Leave it empty to add one later.");
                return;
            }
            Role role = ADMIN.equals(groupBox.getValue()) ? Role.ADMIN : Role.USER;
            boolean enabled = "Enabled".equals(statusBox.getValue());

            createButton.setDisable(true);
            regenerate.setDisable(true);
            accounts.createUser(session.token(), role, enabled, username, fullName, email, passwordText.toCharArray())
                    .whenComplete((created, error) -> Platform.runLater(() -> {
                        if (error == null) {
                            usernameField.setDisable(true);
                            nameField.setDisable(true);
                            emailField.setDisable(true);
                            groupBox.setDisable(true);
                            statusBox.setDisable(true);
                            result.setText("User " + created.username() + " created. Copy the password now: it is not "
                                    + "shown again once this window is closed.");
                            result.setVisible(true);
                            result.setManaged(true);
                            closeButton.setText("Close");
                            closeButton.getStyleClass().setAll("button");
                            copyToClipboard(passwordText, copy);
                        } else {
                            createButton.setDisable(false);
                            regenerate.setDisable(false);
                            Alerts.error(dialog, "Could not create user", Messages.forAccountError(error));
                        }
                    }));
        });

        int row = 0;
        grid.add(new Label("Username:"), 0, row);
        grid.add(usernameField, 1, row++);
        grid.add(new Label("Full Name:"), 0, row);
        grid.add(nameField, 1, row++);
        grid.add(new Label("Email:"), 0, row);
        grid.add(emailField, 1, row++);
        grid.add(new Label("Group Type:"), 0, row);
        grid.add(groupBox, 1, row++);
        grid.add(new Label("Status:"), 0, row);
        grid.add(statusBox, 1, row++);
        grid.add(new Label("Temporary Password:"), 0, row);
        grid.add(passwordRow, 1, row++);
        grid.add(note, 1, row++);
        grid.add(result, 1, row++);
        grid.add(createButton, 0, row);
        grid.add(closeButton, 1, row);

        Scene scene = new Scene(grid, 680, 540);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        dialog.setOnHidden(e -> passwordField.clear());
        dialog.setScene(scene);
        dialog.showAndWait();
    }

    private String generate() {
        return PasswordGenerator.generate(policy);
    }

    /**
     * Copies the password and removes it from the clipboard again after {@value #CLIPBOARD_SECONDS} seconds,
     * unless something else has been copied since.
     */
    private static void copyToClipboard(String password, Button copyButton) {
        Clipboard clipboard = Clipboard.getSystemClipboard();
        ClipboardContent content = new ClipboardContent();
        content.putString(password);
        clipboard.setContent(content);
        copyButton.setText("Copied");

        PauseTransition clear = new PauseTransition(Duration.seconds(CLIPBOARD_SECONDS));
        clear.setOnFinished(e -> {
            if (password.equals(clipboard.getString())) {
                clipboard.clear();
            }
            copyButton.setText("Copy");
        });
        clear.play();
    }
}
