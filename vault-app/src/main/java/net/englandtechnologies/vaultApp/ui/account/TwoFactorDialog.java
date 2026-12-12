package net.englandtechnologies.vaultApp.ui.account;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.api.ApiException;
import net.englandtechnologies.vaultApp.api.ApiModels.Ceremony;
import net.englandtechnologies.vaultApp.api.ApiModels.MfaChallenge;
import net.englandtechnologies.vaultApp.api.LoginService;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.BrowserLauncher;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.util.concurrent.CompletionException;
import java.util.function.Consumer;

/**
 * The second step of signing in, shown after the password was accepted: the six digit code from the
 * authenticator app, a one-time recovery code, or a passkey (which opens the web browser).
 *
 * <p>The server allows five wrong tries and about five minutes. After that the person starts again from the
 * password, so the dialog just says what happened and closes on Cancel.</p>
 */
public final class TwoFactorDialog {

    private final Window owner;
    private final LoginService login;
    private final BrowserLauncher browser;
    private final MfaChallenge challenge;
    private final Consumer<Session> onSuccess;
    private final Runnable onCancelled;

    private PasskeyWaiter<java.util.Optional<Session>> waiter;
    private boolean recoveryMode;
    private boolean done;

    /**
     * @param onSuccess   called on the FX thread with the new session; the dialog has closed
     * @param onCancelled called on the FX thread if the person gave up
     */
    public TwoFactorDialog(Window owner, LoginService login, BrowserLauncher browser, MfaChallenge challenge,
                           Consumer<Session> onSuccess, Runnable onCancelled) {
        this.owner = owner;
        this.login = login;
        this.browser = browser;
        this.challenge = challenge;
        this.onSuccess = onSuccess;
        this.onCancelled = onCancelled;
    }

    public void showAndWait() {
        Stage dialog = new Stage();
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(owner);
        dialog.setTitle("Two-Step Verification");
        Icons.apply(dialog);

        Label title = new Label("Two-Step Verification");
        title.getStyleClass().add("login-title");
        Label prompt = new Label();
        prompt.setWrapText(true);
        prompt.setMaxWidth(360);
        TextField code = new TextField();
        code.setMaxWidth(260);
        Label message = new Label();
        message.setWrapText(true);
        message.setMaxWidth(360);
        message.setVisible(false);
        message.setManaged(false);

        Button verify = new Button("Verify");
        verify.setDefaultButton(true);
        Button toggle = new Button();
        toggle.getStyleClass().add("button-cancel");
        Button passkey = new Button("Use a Passkey");
        passkey.getStyleClass().add("button-cancel");
        boolean totp = challenge.offers("totp");
        boolean recovery = challenge.offers("recovery");
        passkey.setVisible(challenge.offers("passkey"));
        passkey.setManaged(challenge.offers("passkey"));
        toggle.setVisible(totp && recovery);
        toggle.setManaged(totp && recovery);
        recoveryMode = !totp; // an account with only passkeys and recovery codes starts on the recovery code
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("button-cancel");

        Runnable refreshMode = () -> {
            prompt.setText(recoveryMode
                    ? "Enter one of your recovery codes. Each one works only once."
                    : "Enter the 6-digit code from your authenticator app.");
            code.setPromptText(recoveryMode ? "xxxxx-xxxxx" : "123456");
            code.clear();
            toggle.setText(recoveryMode ? "Use the Authenticator App" : "Use a Recovery Code");
            verify.setVisible(totp || recovery);
            verify.setManaged(totp || recovery);
            code.setVisible(totp || recovery);
            code.setManaged(totp || recovery);
        };
        refreshMode.run();
        toggle.setOnAction(e -> {
            recoveryMode = !recoveryMode;
            refreshMode.run();
            hide(message);
        });

        Runnable busyOff = () -> {
            verify.setDisable(false);
            passkey.setDisable(false);
            code.setDisable(false);
        };

        verify.setOnAction(e -> {
            String typed = code.getText().trim();
            if (typed.isEmpty()) {
                show(message, "Enter the code.", true);
                return;
            }
            verify.setDisable(true);
            code.setDisable(true);
            hide(message);
            login.verifySecondFactor(challenge, recoveryMode ? "recovery" : "totp", typed)
                    .whenComplete((session, error) -> Platform.runLater(() -> {
                        if (error == null) {
                            finish(dialog, session);
                            return;
                        }
                        busyOff.run();
                        code.clear();
                        code.requestFocus();
                        show(message, messageFor(error, recoveryMode), true);
                    }));
        });

        passkey.setOnAction(e -> startPasskey(dialog, message, passkey, verify, code));
        cancel.setOnAction(e -> dialog.close());
        dialog.setOnHidden(e -> {
            if (waiter != null) {
                waiter.stop();
            }
            if (!done) {
                onCancelled.run();
            }
        });

        HBox buttons = new HBox(10, verify, cancel);
        buttons.setAlignment(Pos.CENTER);
        VBox layout = new VBox(12, title, prompt, code, message, buttons, toggle, passkey);
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(24));
        layout.getStyleClass().add("form-container");
        Scene scene = new Scene(layout, 420, 400);
        Styles.apply(scene, "Styles.css", "app.css");
        dialog.setScene(scene);
        dialog.setOnShown(e -> code.requestFocus());
        dialog.showAndWait();
    }

    private void finish(Stage dialog, Session session) {
        done = true;
        dialog.close();
        onSuccess.accept(session);
    }

    private void startPasskey(Stage dialog, Label message, Button passkey, Button verify, TextField code) {
        passkey.setDisable(true);
        verify.setDisable(true);
        code.setDisable(true);
        show(message, "Starting...", false);
        login.startPasskey(challenge).whenComplete((ceremony, error) -> Platform.runLater(() -> {
            if (error != null) {
                passkey.setDisable(false);
                verify.setDisable(false);
                code.setDisable(false);
                show(message, messageFor(error, false), true);
                return;
            }
            openInBrowser(ceremony);
            show(message, "Finish in your web browser, then come back here.\n\nIf no browser opened, copy this link into one:\n"
                    + ceremony.url(), false);
            Button copy = new Button("Copy Link");
            copy.getStyleClass().add("button-cancel");
            copy.setOnAction(ev -> {
                ClipboardContent content = new ClipboardContent();
                content.putString(ceremony.url());
                Clipboard.getSystemClipboard().setContent(content);
            });
            ((VBox) message.getParent()).getChildren().add(((VBox) message.getParent()).getChildren().indexOf(message) + 1, copy);
            waiter = new PasskeyWaiter<>(() -> login.pollPasskey(challenge, ceremony), java.util.Optional::isPresent,
                    session -> finish(dialog, session.orElseThrow()),
                    failure -> {
                        ((VBox) message.getParent()).getChildren().remove(copy);
                        passkey.setDisable(false);
                        verify.setDisable(false);
                        code.setDisable(false);
                        show(message, "The passkey was not accepted, or it took too long. Try again, or use another method.", true);
                        logger.getLogger().info("Passkey sign-in did not complete: " + failure.getClass().getSimpleName());
                    }, ceremony.expiresInSeconds());
            waiter.start();
        }));
    }

    private void openInBrowser(Ceremony ceremony) {
        try {
            browser.open(ceremony.url());
        } catch (RuntimeException e) {
            logger.getLogger().info("Could not open the web browser: " + e.getClass().getSimpleName());
        }
    }

    private static String messageFor(Throwable error, boolean recovery) {
        Throwable cause = error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
        if (cause instanceof ApiException api && api.kind() == ApiException.Kind.INVALID_CREDENTIALS) {
            return recovery
                    ? "That recovery code did not work. After five wrong tries you have to sign in again."
                    : "That code did not work. Check the time on your phone, or use a recovery code.";
        }
        return Messages.forAccountError(error);
    }

    private static void show(Label label, String text, boolean error) {
        label.setText(text);
        label.getStyleClass().removeAll("error-label", "info-label");
        label.getStyleClass().add(error ? "error-label" : "info-label");
        label.setVisible(true);
        label.setManaged(true);
    }

    private static void hide(Label label) {
        label.setVisible(false);
        label.setManaged(false);
    }
}
