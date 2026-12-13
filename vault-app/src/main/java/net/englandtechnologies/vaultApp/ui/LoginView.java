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
import net.englandtechnologies.vaultApp.api.ApiModels;
import net.englandtechnologies.vaultApp.api.LoginService;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.account.PasskeySignInDialog;
import net.englandtechnologies.vaultApp.ui.account.TwoFactorDialog;

import java.util.concurrent.CompletionException;
import java.util.function.Consumer;

/**
 * The login screen: username, password, a Login button, a progress spinner and an inline message.
 * Enter submits. The inputs are disabled while a request runs. The network and the key derivation
 * run off the FX thread; the result comes back through {@link Platform#runLater}.
 */
final class LoginView {

    private final LoginService loginService;
    private final BrowserLauncher browser;
    private final Consumer<Session> onSuccess;

    private final TextField usernameField = new TextField();
    private final PasswordField passwordField = new PasswordField();
    private final Button loginButton = new Button("Login");
    private final Button createAccountButton = new Button("Create account");
    private final Button passkeyButton = new Button("Sign in with a passkey");
    private final ProgressIndicator progress = new ProgressIndicator();
    private final Label message = new Label();
    private final Scene scene;

    /**
     * @param loginService the login flow
     * @param onSuccess    called on the FX thread with the new session
     * @param notice       text to show at the start (for example "Your session expired."), or null
     * @param isError      whether the notice is an error (red) or information (gray)
     */
    LoginView(LoginService loginService, BrowserLauncher browser, Consumer<Session> onSuccess, String notice, boolean isError) {
        this.loginService = loginService;
        this.browser = browser;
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

        for (Button b : new Button[]{passkeyButton}) {
            b.getStyleClass().add("button-cancel");
            b.setVisible(false);
            b.setManaged(false);
        }
        passkeyButton.setOnAction(e -> new PasskeySignInDialog(passkeyButton.getScene().getWindow(), loginService, browser, onSuccess).showAndWait());

        VBox root = new VBox(10, title, userLabel, usernameField, passLabel, passwordField, message, progress,
                loginButton, passkeyButton, createAccountButton);
        root.setAlignment(Pos.CENTER);
        scene = new Scene(root, 440, 520);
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

    /**
     * Shows "Sign in with a passkey". Called when the server allows accounts to sign in that way.
     */
    void offerPasskeyLogin() {
        passkeyButton.setVisible(true);
        passkeyButton.setManaged(true);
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

        loginService.login(username, password).whenComplete((step, error) -> Platform.runLater(() -> {
            if (error == null) {
                switch (step) {
                    case ApiModels.SignedIn signedIn -> onSuccess.accept(signedIn.session());
                    case ApiModels.SecondFactorNeeded needed -> askSecondFactor(needed.challenge());
                }
                return;
            }
            setBusy(false);
            Throwable cause = error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
            if (cause instanceof net.englandtechnologies.vaultApp.api.KdfRejectedException rejected) {
                askAboutWeakerSettings(rejected);
                return;
            }
            showMessage(messageFor(cause), true);
            passwordField.requestFocus();
        }));
    }

    /**
     * A server asked for weaker password protection. Nothing was derived or sent. A flat refusal when it is under the
     * program's floor; when it is only weaker than last time, the person may accept it on purpose (the default is not to).
     */
    private void askAboutWeakerSettings(net.englandtechnologies.vaultApp.api.KdfRejectedException rejected) {
        if (rejected.reason() != net.englandtechnologies.vaultApp.api.KdfRejectedException.Reason.WEAKER_THAN_PINNED) {
            showMessage(KdfMessages.text(rejected), true);
            passwordField.requestFocus();
            return;
        }
        javafx.scene.control.ButtonType refuse = new javafx.scene.control.ButtonType("Do Not Sign In",
                javafx.scene.control.ButtonBar.ButtonData.OK_DONE);
        javafx.scene.control.ButtonType accept = new javafx.scene.control.ButtonType("Accept Weaker Settings",
                javafx.scene.control.ButtonBar.ButtonData.OTHER);
        javafx.scene.control.Alert alert = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.WARNING);
        alert.initOwner(scene.getWindow());
        alert.setTitle("Weaker Password Protection");
        alert.setHeaderText("The server changed how your password is protected");
        alert.setContentText(KdfMessages.question(rejected));
        alert.getButtonTypes().setAll(refuse, accept);
        Alerts.style(alert);
        boolean accepted = alert.showAndWait().filter(b -> b == accept).isPresent();
        if (accepted) {
            loginService.acceptWeakerSettings(rejected);
            showMessage("The weaker settings were accepted for this account. Sign in again.", false);
        } else {
            showMessage(KdfMessages.text(rejected), true);
        }
        passwordField.requestFocus();
    }

    /**
     * The password was accepted but the account has a second factor. The dialog finishes the sign-in; if the
     * person gives up, the login screen is usable again (the password must be typed again).
     */
    private void askSecondFactor(ApiModels.MfaChallenge challenge) {
        new TwoFactorDialog(scene.getWindow(), loginService, browser, challenge, onSuccess, () -> {
            setBusy(false);
            passwordField.requestFocus();
        }).showAndWait();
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
            case INVALID_SESSION, PROTOCOL, FORBIDDEN, USERNAME_TAKEN, EMAIL_TAKEN, UNSUPPORTED, PERMISSION_EXISTS, TEMPLATE_EXISTS, REGISTRATION_CLOSED,
                 VAULT_CONFLICT, VAULT_SLOT_REQUIRED, KDF_REJECTED ->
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
