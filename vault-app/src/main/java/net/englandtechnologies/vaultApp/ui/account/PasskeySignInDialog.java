package net.englandtechnologies.vaultApp.ui.account;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.api.ApiModels.PasswordlessStart;
import net.englandtechnologies.vaultApp.api.LoginService;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.BrowserLauncher;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.util.Optional;
import java.util.function.Consumer;

/**
 * Signing in with a passkey instead of the password. The program opens the web browser, the person picks their
 * passkey there, and this dialog collects the session when the browser is done. No username is typed: the
 * passkey says who it belongs to.
 */
public final class PasskeySignInDialog {

    private final Window owner;
    private final LoginService login;
    private final BrowserLauncher browser;
    private final Consumer<Session> onSuccess;

    private PasskeyWaiter<Optional<Session>> waiter;
    private boolean done;

    public PasskeySignInDialog(Window owner, LoginService login, BrowserLauncher browser, Consumer<Session> onSuccess) {
        this.owner = owner;
        this.login = login;
        this.browser = browser;
        this.onSuccess = onSuccess;
    }

    public void showAndWait() {
        Stage dialog = new Stage();
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(owner);
        dialog.setTitle("Sign In With a Passkey");
        Icons.apply(dialog);

        Label title = new Label("Sign In With a Passkey");
        title.getStyleClass().add("login-title");
        Label text = new Label("Starting...");
        text.setWrapText(true);
        text.setMaxWidth(400);
        Label code = new Label();
        code.getStyleClass().add("login-title");
        code.setVisible(false);
        code.setManaged(false);
        TextField link = new TextField();
        link.setEditable(false);
        link.setMaxWidth(400);
        link.setVisible(false);
        link.setManaged(false);
        Button again = new Button("Open Browser Again");
        again.getStyleClass().add("button");
        again.setVisible(false);
        again.setManaged(false);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("button-cancel");
        cancel.setOnAction(e -> dialog.close());
        dialog.setOnHidden(e -> {
            if (waiter != null) {
                waiter.stop();
            }
            link.clear();
        });

        login.startPasswordless().whenComplete((start, error) -> Platform.runLater(() -> {
            if (error != null) {
                text.setText(Messages.forAccountError(error));
                text.getStyleClass().add("error-label");
                return;
            }
            open(start);
            if (!start.displayCode().isEmpty()) {
                code.setText(start.displayCode());
                code.setVisible(true);
                code.setManaged(true);
            }
            text.setText("Finish in your web browser. "
                    + (start.displayCode().isEmpty() ? "" : "Type the code below when the page asks for it, then choose your passkey. ")
                    + "Do this only if you started this sign-in. Never read this code out or type it for anyone else.\n\n"
                    + "If no browser opened, copy this link into one:");
            link.setText(start.ceremony().url());
            link.setVisible(true);
            link.setManaged(true);
            again.setVisible(true);
            again.setManaged(true);
            again.setOnAction(e -> open(start));
            waiter = new PasskeyWaiter<>(() -> login.pollPasswordless(start), Optional::isPresent,
                    session -> {
                        done = true;
                        dialog.close();
                        onSuccess.accept(session.orElseThrow());
                    },
                    failure -> {
                        text.setText("The passkey was not accepted, or it took too long. Close this window and try again. "
                                + "Passkey sign-in works only for accounts that turned it on, with a passkey saved on a device or "
                                + "password manager (not a basic security key).");
                        text.getStyleClass().add("error-label");
                        logger.getLogger().info("Passkey sign-in did not complete: " + failure.getClass().getSimpleName());
                    }, start.ceremony().expiresInSeconds());
            waiter.start();
        }));

        HBox buttons = new HBox(10, again, cancel);
        buttons.setAlignment(Pos.CENTER);
        VBox layout = new VBox(12, title, text, code, link, buttons);
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(24));
        layout.getStyleClass().add("form-container");
        Scene scene = new Scene(layout, 480, 400);
        Styles.apply(scene, "Styles.css", "app.css");
        dialog.setScene(scene);
        dialog.showAndWait();
        if (!done) {
            // Closed without finishing: nothing to clean up, the login screen is still there.
            logger.getLogger().info("Passkey sign-in dialog closed.");
        }
    }

    private void open(PasswordlessStart start) {
        try {
            browser.open(start.ceremony().url());
        } catch (RuntimeException e) {
            logger.getLogger().info("Could not open the web browser: " + e.getClass().getSimpleName());
        }
    }
}
