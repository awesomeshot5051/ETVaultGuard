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
        // Every way of signing in ends here, so an account that still has to finish upgrading to the newer sign-in method is
        // asked for the one thing it needs (a fresh authenticator code) before the session is used.
        this.onSuccess = session -> finishSignIn(session, onSuccess);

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
        passkeyButton.setOnAction(e -> new PasskeySignInDialog(passkeyButton.getScene().getWindow(), loginService, browser,
                session -> offerPasswordUpgrade(session, onSuccess)).showAndWait());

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
        if (!installKeyChecked) {
            installKeyChecked = true;
            Platform.runLater(this::checkInstallKey);
        }
    }

    private boolean installKeyChecked;

    /**
     * The key that ties sign-ins to this computer is damaged. It is replaced only if the person says so: the warning
     * explains that sessions tied to the old key stop working, and Cancel (the default) leaves everything as it is.
     */
    private void checkInstallKey() {
        if (loginService.installBinding().state() != net.englandtechnologies.vaultApp.api.InstallBinding.State.DAMAGED) {
            return;
        }
        boolean replaced = loginService.installBinding().repairDamagedKey(() -> {
            javafx.scene.control.ButtonType cancel = new javafx.scene.control.ButtonType("Cancel",
                    javafx.scene.control.ButtonBar.ButtonData.CANCEL_CLOSE);
            javafx.scene.control.ButtonType replace = new javafx.scene.control.ButtonType("Replace Key",
                    javafx.scene.control.ButtonBar.ButtonData.OTHER);
            javafx.scene.control.Alert alert = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.WARNING);
            alert.initOwner(scene.getWindow());
            alert.setTitle("Replace This Computer's Key?");
            alert.setHeaderText("The key that ties your sign-ins to this computer is damaged");
            alert.setContentText(net.englandtechnologies.vaultApp.api.InstallBinding.damagedKeyWarning());
            alert.getButtonTypes().setAll(cancel, replace);
            ((Button) alert.getDialogPane().lookupButton(cancel)).setDefaultButton(true);
            ((Button) alert.getDialogPane().lookupButton(replace)).setDefaultButton(false);
            Alerts.style(alert);
            return alert.showAndWait().filter(b -> b == replace).isPresent();
        });
        showMessage(replaced ? "A new key was created for this computer. Sign in again where asked."
                : "Sign-ins are not tied to this computer until the damaged key is replaced.", !replaced);
    }

    /**
     * A sign-in finished. If the account is waiting to finish upgrading and needs a fresh authenticator code, ask for it
     * (or let the person skip: the account then stays on the old sign-in method and is offered again next time).
     */
    private void finishSignIn(Session session, Consumer<Session> next) {
        if (!loginService.upgradeWaitingForCode(session)) {
            next.accept(session);
            return;
        }
        javafx.scene.control.TextInputDialog dialog = new javafx.scene.control.TextInputDialog();
        dialog.initOwner(scene.getWindow());
        dialog.setTitle("Finish Upgrading Sign-In");
        dialog.setHeaderText("Enter a new code from your authenticator app");
        dialog.setContentText("Code (a recovery code also works). Cancel to do this next time:");
        Alerts.style(dialog);
        java.util.Optional<String> code = dialog.showAndWait().map(String::trim).filter(c -> !c.isEmpty());
        if (code.isEmpty()) {
            loginService.discardPendingUpgrade();
            next.accept(session);
            return;
        }
        String method = code.get().matches("\\d{6}") ? "totp" : "recovery";
        loginService.upgradeAfterSecondFactor(session, method, code.get()).whenComplete((outcome, error) -> Platform.runLater(() -> {
            if (error == null && outcome != null && outcome.status() == LoginService.UpgradeStatus.WRONG_CODE) {
                showMessage("That code was not accepted.", true);
                finishSignIn(session, next); // asked again, at most twice: the service cancels the upgrade after the third wrong code
                return;
            }
            if (error != null || outcome == null || outcome.status() == LoginService.UpgradeStatus.GAVE_UP) {
                loginService.discardPendingUpgrade();
                if (outcome != null && outcome.status() == LoginService.UpgradeStatus.GAVE_UP) {
                    showMessage("Too many codes were not accepted, so the upgrade was cancelled. You are signed in as before, and it will be offered again next time.", true);
                }
                next.accept(session);
                return;
            }
            next.accept(outcome.session() != null ? outcome.session() : session);
        }));
    }

    /**
     * A sign-in with a passkey alone never used the password, so the account cannot move to the newer sign-in by itself. If the server
     * says it is still on the old one, the password is asked for once. Never holds the sign-in back: "Not Now", too many wrong tries,
     * a server that cannot say, or any failure all end in the same place, signed in, and the offer comes again at the next passkey sign-in.
     */
    private void offerPasswordUpgrade(Session session, Consumer<Session> next) {
        loginService.offerPasswordUpgrade(session).whenComplete((offer, error) -> Platform.runLater(() -> {
            if (error != null || offer == null || offer == LoginService.PasswordUpgradeOffer.NONE) {
                next.accept(session);
                return;
            }
            askPasswordForUpgrade(session, offer == LoginService.PasswordUpgradeOffer.ASK_PASSWORD_AND_CODE, null, next);
        }));
    }

    private void askPasswordForUpgrade(Session session, boolean needsCode, String note, Consumer<Session> next) {
        javafx.scene.control.Dialog<javafx.scene.control.ButtonType> dialog = new javafx.scene.control.Dialog<>();
        dialog.initOwner(scene.getWindow());
        dialog.setTitle("Move to the Newer Sign-In");
        dialog.setHeaderText("Enter your password once to finish moving this account to the newer sign-in");
        Label explanation = new Label("You signed in with a passkey, so this program has not seen your password. The newer sign-in needs it "
                + "once, here. Only a value worked out from it is sent, and the password is not kept. You can do this later.");
        explanation.setWrapText(true);
        explanation.setMaxWidth(380);
        PasswordField passwordInput = new PasswordField();
        passwordInput.setPromptText("Password");
        TextField codeInput = new TextField();
        codeInput.setPromptText("Authenticator code (a recovery code also works)");
        VBox content = new VBox(8, explanation);
        if (note != null) {
            Label noteLabel = new Label(note);
            noteLabel.setWrapText(true);
            noteLabel.setMaxWidth(380);
            content.getChildren().add(noteLabel);
        }
        content.getChildren().add(passwordInput);
        if (needsCode) {
            content.getChildren().add(codeInput);
        }
        dialog.getDialogPane().setContent(content);
        javafx.scene.control.ButtonType later = new javafx.scene.control.ButtonType("Not Now", javafx.scene.control.ButtonBar.ButtonData.CANCEL_CLOSE);
        javafx.scene.control.ButtonType go = new javafx.scene.control.ButtonType("Move Account", javafx.scene.control.ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().setAll(later, go);
        Alerts.style(dialog);
        Platform.runLater(passwordInput::requestFocus);
        boolean chosen = dialog.showAndWait().filter(b -> b == go).isPresent();
        char[] password = passwordInput.getText().toCharArray();
        passwordInput.clear();
        String code = needsCode ? codeInput.getText().trim() : "";
        if (!chosen || password.length == 0 || (needsCode && code.isEmpty())) {
            java.util.Arrays.fill(password, '\0');
            next.accept(session);
            return;
        }
        String method = !needsCode ? null : code.matches("\\d{6}") ? "totp" : "recovery";
        loginService.upgradeWithPassword(session, password, method, needsCode ? code : null).whenComplete((outcome, error) -> Platform.runLater(() -> {
            if (error == null && outcome != null && outcome.status() == LoginService.UpgradeStatus.WRONG_CREDENTIALS) {
                askPasswordForUpgrade(session, needsCode, "That password" + (needsCode ? " or code" : "") + " was not accepted.", next);
                return;
            }
            if (outcome != null && outcome.status() == LoginService.UpgradeStatus.GAVE_UP) {
                showMessage("Too many tries were not accepted, so the move was cancelled. You are signed in, and it will be offered again next time.", true);
            } else if (error != null || outcome == null || outcome.status() == LoginService.UpgradeStatus.FAILED) {
                showMessage("The account could not be moved to the newer sign-in now. You are signed in, and it will be offered again next time.", true);
            }
            next.accept(session);
        }));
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
            if (cause instanceof ApiException damaged && damaged.kind() == ApiException.Kind.SCHEME_PINS_DAMAGED) {
                askToResetSchemePins();
                return;
            }
            if (cause instanceof ApiException damaged && damaged.kind() == ApiException.Kind.KDF_PINS_DAMAGED) {
                askToResetKdfPins();
                return;
            }
            showMessage(messageFor(cause), true);
            passwordField.requestFocus();
        }));
    }

    /**
     * The record of what password protection each account had could not be read. Nothing was derived or sent, and nothing is until the
     * person resets it. They are told what that costs: until each account signs in again, a server can ask for weaker settings than before
     * and this program will compare them only with its fixed floor.
     */
    private void askToResetKdfPins() {
        javafx.scene.control.ButtonType keep = new javafx.scene.control.ButtonType("Do Not Reset", javafx.scene.control.ButtonBar.ButtonData.CANCEL_CLOSE);
        javafx.scene.control.ButtonType reset = new javafx.scene.control.ButtonType("Reset the Record", javafx.scene.control.ButtonBar.ButtonData.OTHER);
        javafx.scene.control.Alert alert = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.WARNING);
        alert.initOwner(scene.getWindow());
        alert.setTitle("Password Protection Record Damaged");
        alert.setHeaderText("The program lost track of how your passwords were protected");
        alert.setContentText("For your safety the program will not sign in while this record is damaged. If you reset the record, it starts "
                + "empty: until each account signs in again, a server could ask for weaker password protection than before without this "
                + "program noticing, as long as it is above the program's fixed minimum. Reset it only if you trust this server.");
        alert.getButtonTypes().setAll(keep, reset);
        ((Button) alert.getDialogPane().lookupButton(keep)).setDefaultButton(true);
        ((Button) alert.getDialogPane().lookupButton(reset)).setDefaultButton(false);
        Alerts.style(alert);
        if (alert.showAndWait().filter(b -> b == reset).isPresent()) {
            loginService.resetKdfPins();
            showMessage("The record was reset. Sign in again.", false);
        } else {
            showMessage("Sign-in stays refused until the record is reset.", true);
        }
        passwordField.requestFocus();
    }

    /**
     * The record of which accounts moved to the newer sign-in could not be read. Nothing was sent. The old sign-in stays refused for every
     * account until the person resets the record, which they are told weakens a protection until each account signs in again.
     */
    private void askToResetSchemePins() {
        javafx.scene.control.ButtonType keep = new javafx.scene.control.ButtonType("Do Not Reset", javafx.scene.control.ButtonBar.ButtonData.CANCEL_CLOSE);
        javafx.scene.control.ButtonType reset = new javafx.scene.control.ButtonType("Reset the Record", javafx.scene.control.ButtonBar.ButtonData.OTHER);
        javafx.scene.control.Alert alert = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.WARNING);
        alert.initOwner(scene.getWindow());
        alert.setTitle("Sign-In Record Damaged");
        alert.setHeaderText("The program lost track of which accounts use the newer sign-in");
        alert.setContentText("For your safety the program will not use the old sign-in while this record is damaged, so you cannot sign in with it. "
                + "If you reset the record, it starts empty: every account is treated as new until it signs in again, and until then a "
                + "server could offer the old sign-in without this program noticing. Reset it only if you trust this server.");
        alert.getButtonTypes().setAll(keep, reset);
        ((Button) alert.getDialogPane().lookupButton(keep)).setDefaultButton(true);
        ((Button) alert.getDialogPane().lookupButton(reset)).setDefaultButton(false);
        Alerts.style(alert);
        if (alert.showAndWait().filter(b -> b == reset).isPresent()) {
            loginService.resetSchemePins();
            showMessage("The record was reset. Sign in again.", false);
        } else {
            showMessage("The old sign-in stays refused until the record is reset.", true);
        }
        passwordField.requestFocus();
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
            case CLOCK_SKEW -> api.getMessage();
            case BINDING_REQUIRED -> "This server only accepts sign-ins tied to this computer's key, and no key could be used.";
            case BINDING_REJECTED -> "The server did not accept this computer's proof. Try again; if it keeps happening, check the server address.";
            case SERVER_ID_MISMATCH -> "The server named itself differently from the configured address, so nothing was sent. Check the server address.";
            case SCHEME_PINS_DAMAGED -> "The program's record of which accounts use the newer sign-in is damaged, so the old sign-in is refused.";
            case KDF_PINS_DAMAGED -> "The program's record of how your passwords were protected is damaged, so sign-in is refused until it is reset.";
            case SCHEME_DOWNGRADE -> "This account used the newer sign-in before and the server now offers only the old one, so the program refuses to sign in. Contact your administrator.";
            case INVALID_SESSION, PROTOCOL, USE_DPOP_NONCE, FORBIDDEN, USERNAME_TAKEN, EMAIL_TAKEN, UNSUPPORTED, PERMISSION_EXISTS, TEMPLATE_EXISTS, REGISTRATION_CLOSED,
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
