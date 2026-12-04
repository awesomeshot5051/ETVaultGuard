package net.englandtechnologies.vaultApp.ui;

import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.api.ApiException;
import net.englandtechnologies.vaultApp.api.LoginService;
import net.englandtechnologies.vaultApp.api.Session;

import java.util.concurrent.CompletionException;
import java.util.function.Consumer;

/**
 * The login screen: username, password, a Login button, a progress spinner and an inline message.
 * Enter submits. The inputs are disabled while a request runs. The network and the key derivation
 * run off the FX thread; the result comes back through {@link Platform#runLater}.
 */
final class LoginView {

    private final LoginService loginService;
    private final Consumer<Session> onSuccess;

    private final TextField usernameField = new TextField();
    private final PasswordField passwordField = new PasswordField();
    private final Button loginButton = new Button("Login");
    private final Button createAccountButton = new Button("Create account");
    private final ProgressIndicator progress = new ProgressIndicator();
    private final Label message = new Label();
    private final Scene scene;

    /**
     * @param loginService the login flow
     * @param onSuccess    called on the FX thread with the new session
     * @param notice       text to show at the start (for example "Your session expired."), or null
     * @param isError      whether the notice is an error (red) or information (grey)
     */
    LoginView(LoginService loginService, Consumer<Session> onSuccess, String notice, boolean isError) {
        this.loginService = loginService;
        this.onSuccess = onSuccess;

        Label title = new Label("ETVaultGuard");
        title.getStyleClass().add("login-title");

        Label userLabel = new Label("Username:");
        usernameField.setPromptText("Username");
        usernameField.setMaxWidth(280);

        Label passLabel = new Label("Password:");
        passwordField.setPromptText("Password");
        passwordField.setMaxWidth(280);

        message.setMaxWidth(280);
        message.setManaged(false);
        message.setVisible(false);
        if (notice != null) {
            showMessage(notice, isError);
        }

        progress.setPrefSize(24, 24);
        progress.setMaxSize(24, 24);
        progress.setVisible(false);
        progress.setManaged(false);

        loginButton.setDefaultButton(true);
        loginButton.setOnAction(e -> submit());

        createAccountButton.getStyleClass().add("button-cancel");
        createAccountButton.setVisible(false);
        createAccountButton.setManaged(false);

        VBox root = new VBox(10, title, userLabel, usernameField, passLabel, passwordField, message, progress,
                loginButton, createAccountButton);
        root.setAlignment(Pos.CENTER);
        scene = new Scene(root, 440, 440);
        Styles.apply(scene, "login.css", "app.css");
    }

    Scene scene() {
        return scene;
    }

    /**
     * Shows the "Create account" button. Called when the server says people may register.
     */
    void offerRegistration(Runnable onCreateAccount) {
        createAccountButton.setOnAction(e -> onCreateAccount.run());
        createAccountButton.setVisible(true);
        createAccountButton.setManaged(true);
    }

    void prefillUsername(String username) {
        usernameField.setText(username);
    }

    void focusFirstField() {
        Platform.runLater(() -> (usernameField.getText().isEmpty() ? usernameField : passwordField).requestFocus());
    }

    private void submit() {
        String username = usernameField.getText().trim();
        if (username.isEmpty() || passwordField.getText().isEmpty()) {
            showMessage("Enter your username and password.", true);
            return;
        }
        // The password moves out of the text field into an array that LoginService wipes.
        char[] password = passwordField.getText().toCharArray();
        passwordField.clear();
        setBusy(true);
        hideMessage();

        loginService.login(username, password).whenComplete((session, error) -> Platform.runLater(() -> {
            if (error == null) {
                onSuccess.accept(session);
                return;
            }
            setBusy(false);
            Throwable cause = error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
            showMessage(messageFor(cause), true);
            passwordField.requestFocus();
        }));
    }

    private static String messageFor(Throwable cause) {
        if (!(cause instanceof ApiException api)) {
            logger.getLogger().severe("Login failed unexpectedly.", cause);
            return "Login failed unexpectedly. See the log for details.";
        }
        logger.getLogger().info("Login failed: " + api.kind() + " (" + api.getMessage() + ")");
        return switch (api.kind()) {
            case INVALID_CREDENTIALS, BAD_REQUEST -> "Invalid username or password.";
            case RATE_LIMITED -> "Too many attempts. Try again in " + waitText(api.retryAfterSeconds()) + ".";
            case SERVER_UNAVAILABLE, TRANSPORT -> "The server is unavailable. Check your connection and try again.";
            case TLS -> "The server's security certificate could not be verified.";
            case INVALID_SESSION, PROTOCOL, FORBIDDEN, USERNAME_TAKEN, UNSUPPORTED, PERMISSION_EXISTS, TEMPLATE_EXISTS, REGISTRATION_CLOSED ->
                    "The server sent an unexpected response.";
        };
    }

    private static String waitText(long seconds) {
        if (seconds < 90) {
            return seconds + (seconds == 1 ? " second" : " seconds");
        }
        long minutes = (seconds + 59) / 60;
        return minutes + " minutes";
    }

    private void setBusy(boolean busy) {
        usernameField.setDisable(busy);
        passwordField.setDisable(busy);
        loginButton.setDisable(busy);
        progress.setVisible(busy);
        progress.setManaged(busy);
    }

    private void showMessage(String text, boolean error) {
        message.setText(text);
        message.getStyleClass().removeAll("error-label", "info-label");
        message.getStyleClass().add(error ? "error-label" : "info-label");
        message.setVisible(true);
        message.setManaged(true);
    }

    private void hideMessage() {
        message.setVisible(false);
        message.setManaged(false);
    }
}
