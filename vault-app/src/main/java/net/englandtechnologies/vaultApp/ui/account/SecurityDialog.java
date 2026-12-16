package net.englandtechnologies.vaultApp.ui.account;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.api.ApiModels.Ceremony;
import net.englandtechnologies.vaultApp.api.ApiModels.PasskeyInfo;
import net.englandtechnologies.vaultApp.api.ApiModels.PasskeyProgress;
import net.englandtechnologies.vaultApp.api.ApiModels.SecurityStatus;
import net.englandtechnologies.vaultApp.api.ApiModels.TotpSetup;
import net.englandtechnologies.vaultApp.api.SecurityService;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.BrowserLauncher;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.PasswordPrompt;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.util.List;

/**
 * The Security window: email address, authenticator app, passkeys and recovery codes. Each change asks for the
 * password again. Nothing here decides anything: the server checks every request.
 */
public final class SecurityDialog {

    private final Window owner;
    private final Session session;
    private final SecurityService security;
    private final BrowserLauncher browser;
    private final Runnable onActive;

    private final Label emailLine = new Label();
    private final Label totpLine = new Label();
    private final Label recoveryLine = new Label();
    private final Label passkeyNote = new Label();
    private final ListView<PasskeyInfo> passkeys = new ListView<>();
    private final Button changeEmail = new Button("Change Email");
    private final Button verifyEmail = new Button("Verify Email");
    private final Button totpButton = new Button();
    private final Button newCodes = new Button("New Recovery Codes");
    private final Button addPasskey = new Button("Add Passkey");
    private final Button removePasskey = new Button("Remove Selected");
    private final Label passwordlessLine = new Label();
    private final Button passwordless = new Button();
    private javafx.scene.layout.VBox passwordlessSection;
    private final Label requiredLine = new Label();
    private Stage stage;
    private SecurityStatus current;

    public SecurityDialog(Window owner, Session session, SecurityService security, BrowserLauncher browser, Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.security = security;
        this.browser = browser;
        this.onActive = onActive;
    }

    public void showAndWait() {
        stage = new Stage();
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.initOwner(owner);
        stage.setTitle("Security");
        Icons.apply(stage);

        Label title = new Label("Security");
        title.getStyleClass().add("login-title");

        requiredLine.setStyle("-fx-font-weight: bold;");
        requiredLine.setVisible(false);
        requiredLine.setManaged(false);
        for (Label l : List.of(emailLine, totpLine, recoveryLine, passkeyNote, passwordlessLine, requiredLine)) {
            l.setWrapText(true);
            l.setMaxWidth(470);
        }
        passkeyNote.getStyleClass().add("info-label");
        passkeys.setPrefHeight(100);
        passkeys.setCellFactory(lv -> new javafx.scene.control.ListCell<>() {
            @Override
            protected void updateItem(PasskeyInfo item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.name() + "  (added "
                        + java.time.LocalDate.ofInstant(java.time.Instant.ofEpochMilli(item.createdAt()), java.time.ZoneId.systemDefault()) + ")");
            }
        });
        for (Button b : List.of(changeEmail, verifyEmail, totpButton, newCodes, addPasskey, removePasskey, passwordless)) {
            b.getStyleClass().add("button");
        }

        changeEmail.setOnAction(e -> changeEmail());
        verifyEmail.setOnAction(e -> verifyEmail());
        totpButton.setOnAction(e -> {
            if (current != null && current.totpEnabled()) {
                turnOffTotp();
            } else {
                setUpTotp();
            }
        });
        newCodes.setOnAction(e -> newRecoveryCodes());
        passwordless.setOnAction(e -> togglePasswordless());
        addPasskey.setOnAction(e -> addPasskey());
        removePasskey.setOnAction(e -> removePasskey());
        removePasskey.disableProperty().bind(passkeys.getSelectionModel().selectedItemProperty().isNull());

        Button close = new Button("Close");
        close.getStyleClass().add("button-cancel");
        close.setOnAction(e -> stage.close());

        passwordlessSection = section("Passwordless Sign In", passwordlessLine, row(passwordless));
        passwordlessSection.setVisible(false);
        passwordlessSection.setManaged(false);
        VBox layout = new VBox(10, title, requiredLine,
                section("Email", emailLine, row(changeEmail, verifyEmail)),
                section("Authenticator App", totpLine, row(totpButton)),
                section("Passkeys", passkeyNote, passkeys, row(addPasskey, removePasskey)),
                passwordlessSection,
                section("Recovery Codes", recoveryLine, row(newCodes)),
                thisComputerSection(),
                close);
        layout.setAlignment(Pos.TOP_CENTER);
        layout.setPadding(new Insets(20));
        layout.getStyleClass().add("form-container");
        javafx.scene.control.ScrollPane scroll = new javafx.scene.control.ScrollPane(layout);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("form-container");
        Scene scene = new Scene(scroll, 540, 680);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        reload();
        stage.showAndWait();
    }

    // ---------------------------------------------------------------- showing the state

    private void reload() {
        security.status(session).whenComplete((status, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Security", Messages.forAccountError(error));
                return;
            }
            current = status;
            render(status);
        }));
    }

    private void render(SecurityStatus s) {
        if (s.email() == null) {
            emailLine.setText("No email address on this account. Add one so you can be reached, and for password reset later.");
            changeEmail.setText("Add Email");
        } else {
            emailLine.setText(s.email() + (s.emailVerified() ? "  (verified)" : "  (not verified yet)"));
            changeEmail.setText("Change Email");
        }
        boolean needsVerifying = s.email() != null && !s.emailVerified() && s.emailAvailable();
        verifyEmail.setVisible(needsVerifying);
        verifyEmail.setManaged(needsVerifying);

        totpLine.setText(s.totpEnabled()
                ? "On. You are asked for a 6-digit code when you sign in."
                : "Off. Use an app such as Google Authenticator, Microsoft Authenticator, Aegis, Authy or a password manager.");
        totpButton.setText(s.totpEnabled() ? "Turn Off" : "Set Up");

        passkeys.getItems().setAll(s.passkeys());
        passkeyNote.setText(s.passkeysAvailable()
                ? "A passkey (Apple Passwords, Google Password Manager, Windows Hello, a password manager or a security "
                + "key) can be used instead of a code. It is set up and used in your web browser."
                : "Passkeys are not set up on this server yet.");
        addPasskey.setDisable(!s.passkeysAvailable());

        requiredLine.setText(s.hasSecondFactor()
                ? "Your administrator requires two-step verification. It is set up."
                : "Your administrator requires two-step verification. Set up an authenticator app or add a passkey now.");
        requiredLine.setVisible(s.mfaRequired());
        requiredLine.setManaged(s.mfaRequired());

        boolean showPasswordless = s.passkeyLoginAllowed() && !s.passkeys().isEmpty();
        passwordlessSection.setVisible(showPasswordless || s.passkeyLogin());
        passwordlessSection.setManaged(showPasswordless || s.passkeyLogin());
        passwordlessLine.setText(s.passkeyLogin()
                ? "On. You sign in with a passkey and no password. If you lose every passkey, an administrator has to reset "
                + "your two-step verification. The password is still needed for other things, so remember it."
                : "Off. Turn it on to sign in with only a passkey from the login screen. It works with passkeys saved on a "
                + "phone, computer or password manager (not a basic security key).");
        passwordless.setText(s.passkeyLogin() ? "Use My Password Again" : "Enable passwordless sign in");

        boolean anyFactor = s.totpEnabled() || !s.passkeys().isEmpty();
        recoveryLine.setText(anyFactor
                ? s.recoveryCodesLeft() + " recovery code" + (s.recoveryCodesLeft() == 1 ? "" : "s") + " left."
                : "Turn on an authenticator app or add a passkey first.");
        newCodes.setDisable(!anyFactor);
    }

    // ---------------------------------------------------------------- email

    private void changeEmail() {
        TextInputDialog input = new TextInputDialog(current == null || current.email() == null ? "" : current.email());
        input.initOwner(stage);
        input.setTitle("Email Address");
        input.setHeaderText(null);
        input.setContentText("Email address:");
        Alerts.style(input);
        input.showAndWait().map(String::trim).filter(s -> !s.isEmpty()).ifPresent(email ->
                PasswordPrompt.ask(stage, "Change the email address.").ifPresent(password ->
                        security.changeEmail(session, password, email).whenComplete((v, error) -> Platform.runLater(() -> {
                            if (error != null) {
                                Alerts.error(stage, "Email Address", Messages.forAccountError(error));
                            } else {
                                Alerts.info(stage, "Email Address", current != null && current.emailAvailable()
                                        ? "Saved. A verification code was sent to the new address."
                                        : "Saved.");
                            }
                            reload();
                        }))));
    }

    private void verifyEmail() {
        security.sendEmailCode(session).whenComplete((v, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Verify Email", Messages.forAccountError(error));
                return;
            }
            TextInputDialog input = new TextInputDialog();
            input.initOwner(stage);
            input.setTitle("Verify Email");
            input.setHeaderText(null);
            input.setContentText("Enter the 6-digit code we sent to " + current.email() + ":");
            Alerts.style(input);
            input.showAndWait().map(String::trim).filter(s -> !s.isEmpty()).ifPresent(code ->
                    security.verifyEmail(session, code).whenComplete((ok, failure) -> Platform.runLater(() -> {
                        if (failure != null) {
                            Alerts.error(stage, "Verify Email", "That code did not work. It may have expired: press Verify Email to get a new one.");
                        } else {
                            Alerts.info(stage, "Verify Email", "Your email address is verified.");
                        }
                        reload();
                    })));
        }));
    }

    // ---------------------------------------------------------------- authenticator app

    private void setUpTotp() {
        PasswordPrompt.ask(stage, "Turn on the authenticator app.").ifPresent(password ->
                security.beginTotp(session, password).whenComplete((setup, error) -> Platform.runLater(() -> {
                    if (error != null) {
                        Alerts.error(stage, "Authenticator App", Messages.forAccountError(error));
                        return;
                    }
                    confirmTotp(setup);
                })));
    }

    private void confirmTotp(TotpSetup setup) {
        Stage dialog = new Stage();
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(stage);
        dialog.setTitle("Set Up Authenticator App");
        Icons.apply(dialog);

        Label steps = new Label("1. Open your authenticator app and add an account.\n2. Scan this code, or choose \"enter a "
                + "key\" and type the key below.\n3. Type the 6-digit code the app shows.");
        steps.setWrapText(true);
        steps.setMaxWidth(380);
        Image qr = QrCode.of(setup.uri(), 220);
        ImageView picture = new ImageView(qr);
        picture.setVisible(qr != null);
        picture.setManaged(qr != null);
        TextField key = new TextField(groups(setup.secret()));
        key.setEditable(false);
        key.setMaxWidth(380);
        key.setStyle("-fx-font-family: monospace;");
        Button copy = new Button("Copy Key");
        copy.getStyleClass().add("button-cancel");
        copy.setOnAction(e -> {
            ClipboardContent content = new ClipboardContent();
            content.putString(setup.secret());
            Clipboard.getSystemClipboard().setContent(content);
        });
        TextField code = new TextField();
        code.setPromptText("6-digit code");
        code.setMaxWidth(180);
        Label message = new Label();
        message.getStyleClass().add("error-label");
        message.setVisible(false);
        message.setManaged(false);
        Button confirm = new Button("Turn On");
        confirm.getStyleClass().add("button");
        confirm.setDefaultButton(true);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("button-cancel");
        cancel.setOnAction(e -> dialog.close());
        confirm.setOnAction(e -> {
            confirm.setDisable(true);
            security.confirmTotp(session, code.getText().trim()).whenComplete((codes, error) -> Platform.runLater(() -> {
                if (error != null) {
                    confirm.setDisable(false);
                    message.setText("That code did not match. Check the time on your phone and try the next code.");
                    message.setVisible(true);
                    message.setManaged(true);
                    return;
                }
                // Another window must not be opened from inside this one's event loop (it freezes the program).
                // The codes are shown after this window has closed and showAndWait below has returned.
                pendingCodes = codes;
                dialog.close();
            }));
        });
        dialog.setOnHidden(e -> {
            key.clear();
            reload();
        });

        HBox buttons = new HBox(10, confirm, cancel);
        buttons.setAlignment(Pos.CENTER);
        VBox layout = new VBox(10, steps, picture, key, copy, code, message, buttons);
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(20));
        layout.getStyleClass().add("form-container");
        VBox.setVgrow(picture, Priority.NEVER);
        Scene scene = new Scene(layout, 440, 640);
        Styles.apply(scene, "Styles.css", "app.css");
        dialog.setScene(scene);
        pendingCodes = List.of();
        dialog.showAndWait();
        showPendingCodes();
    }

    private List<String> pendingCodes = List.of();

    /**
     * Shows recovery codes that were produced while a child window was open, now that it has closed.
     */
    private void showPendingCodes() {
        List<String> codes = pendingCodes;
        pendingCodes = List.of();
        if (!codes.isEmpty()) {
            RecoveryCodesDialog.showAndWait(stage, codes);
        }
        reload();
    }

    private void turnOffTotp() {
        if (!Alerts.confirm(stage, "Authenticator App", "Turn off the authenticator app?",
                "Your account will be protected by the password alone" + (current.passkeys().isEmpty() ? "." : " and your passkeys."))) {
            return;
        }
        PasswordPrompt.ask(stage, "Turn off the authenticator app.").ifPresent(password ->
                security.disableTotp(session, password).whenComplete((v, error) -> Platform.runLater(() -> {
                    if (error != null) {
                        Alerts.error(stage, "Authenticator App", Messages.forAccountError(error));
                    }
                    reload();
                })));
    }

    private void newRecoveryCodes() {
        if (!Alerts.confirm(stage, "Recovery Codes", "Make new recovery codes?", "The old codes stop working.")) {
            return;
        }
        PasswordPrompt.ask(stage, "Make new recovery codes.").ifPresent(password ->
                security.newRecoveryCodes(session, password).whenComplete((codes, error) -> Platform.runLater(() -> {
                    if (error != null) {
                        Alerts.error(stage, "Recovery Codes", Messages.forAccountError(error));
                    } else {
                        RecoveryCodesDialog.showAndWait(stage, codes);
                    }
                    reload();
                })));
    }

    private void togglePasswordless() {
        boolean enable = current == null || !current.passkeyLogin();
        if (enable && !Alerts.confirm(stage, "Passkey Sign-In", "Sign in with a passkey instead of the password?",
                "From now on the login screen's \"Sign in with a passkey\" button is the only way in for this account. "
                        + "Make sure your passkey is saved somewhere you will not lose it.")) {
            return;
        }
        PasswordPrompt.ask(stage, enable ? "Turn on passkey sign-in." : "Go back to signing in with the password.")
                .ifPresent(password -> security.setPasswordless(session, password, enable).whenComplete((v, error) -> Platform.runLater(() -> {
                    if (error != null) {
                        Alerts.error(stage, "Passkey Sign-In", Messages.forAccountError(error));
                    }
                    reload();
                })));
    }

    // ---------------------------------------------------------------- passkeys

    private void addPasskey() {
        TextInputDialog input = new TextInputDialog("My passkey");
        input.initOwner(stage);
        input.setTitle("Add Passkey");
        input.setHeaderText(null);
        input.setContentText("A name to recognize it by:");
        Alerts.style(input);
        input.showAndWait().map(String::trim).filter(s -> !s.isEmpty()).ifPresent(name ->
                PasswordPrompt.ask(stage, "Add a passkey.").ifPresent(password ->
                        security.beginPasskey(session, password, name).whenComplete((ceremony, error) -> Platform.runLater(() -> {
                            if (error != null) {
                                Alerts.error(stage, "Add Passkey", Messages.forAccountError(error));
                                return;
                            }
                            waitForBrowser(ceremony);
                        }))));
    }

    private void waitForBrowser(Ceremony ceremony) {
        Stage dialog = new Stage();
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(stage);
        dialog.setTitle("Add Passkey");
        Icons.apply(dialog);
        try {
            browser.open(ceremony.url());
        } catch (RuntimeException e) {
            logger.getLogger().info("Could not open the web browser: " + e.getClass().getSimpleName());
        }
        Label text = new Label("Finish in your web browser: press Continue there and follow your device's prompt.\n\n"
                + "If no browser opened, copy this link into one:");
        text.setWrapText(true);
        text.setMaxWidth(420);
        TextField link = new TextField(ceremony.url());
        link.setEditable(false);
        link.setMaxWidth(420);
        Label status = new Label("Waiting...");
        status.getStyleClass().add("info-label");
        Button again = new Button("Open Browser Again");
        again.getStyleClass().add("button");
        again.setOnAction(e -> browser.open(ceremony.url()));
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("button-cancel");
        cancel.setOnAction(e -> dialog.close());

        PasskeyWaiter<PasskeyProgress> waiter = new PasskeyWaiter<>(() -> security.pollPasskey(session, ceremony),
                p -> p.isDone() || p.isFailed(),
                progress -> {
                    failedPasskey = progress.isFailed();
                    pendingCodes = progress.isFailed() ? List.of() : progress.recoveryCodes();
                    dialog.close();
                },
                failure -> {
                    status.setText("That did not finish. Close this window and try again.");
                    status.getStyleClass().setAll("error-label");
                }, ceremony.expiresInSeconds());
        dialog.setOnHidden(e -> {
            waiter.stop();
            link.clear();
            reload();
        });

        HBox buttons = new HBox(10, again, cancel);
        buttons.setAlignment(Pos.CENTER);
        VBox layout = new VBox(12, text, link, status, buttons);
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(20));
        layout.getStyleClass().add("form-container");
        Scene scene = new Scene(layout, 480, 300);
        Styles.apply(scene, "Styles.css", "app.css");
        dialog.setScene(scene);
        waiter.start();
        failedPasskey = false;
        pendingCodes = List.of();
        dialog.showAndWait();
        if (failedPasskey) {
            Alerts.error(stage, "Add Passkey", "The passkey was not accepted. Try again.");
        }
        showPendingCodes();
    }

    private boolean failedPasskey;

    private void removePasskey() {
        PasskeyInfo selected = passkeys.getSelectionModel().getSelectedItem();
        if (selected == null) {
            return;
        }
        if (!Alerts.confirm(stage, "Remove Passkey", "Remove \"" + selected.name() + "\"?",
                "It can no longer be used to sign in. You can delete it from your device's passkey list as well.")) {
            return;
        }
        PasswordPrompt.ask(stage, "Remove the passkey.").ifPresent(password ->
                security.deletePasskey(session, selected.id(), password).whenComplete((v, error) -> Platform.runLater(() -> {
                    if (error != null) {
                        Alerts.error(stage, "Remove Passkey", Messages.forAccountError(error));
                    }
                    reload();
                })));
    }

    // ---------------------------------------------------------------- layout helpers

    /**
     * Says where the key that ties sign-ins to this computer is kept, so a fall back to a plain file is never silent. It states what each
     * place does and does not protect against.
     */
    private VBox thisComputerSection() {
        Label line = new Label();
        line.setWrapText(true);
        line.setMaxWidth(470);
        line.getStyleClass().add("info-label");
        java.util.Optional<String> where = security.installKeyStorage();
        if (where.isEmpty()) {
            line.setText("Sign-ins are not tied to a key on this computer.");
        } else {
            boolean keyring = where.get().startsWith("the system keyring");
            line.setText("Sign-ins are tied to a key on this computer, kept in " + where.get() + ". "
                    + (keyring
                    ? "It is not in a file that a backup or a copy of your files would carry. A program running as you can still ask the keyring for it."
                    : "Anyone who can read your files can copy it."));
        }
        return section("This Computer", line);
    }

    private static VBox section(String heading, javafx.scene.Node... content) {
        Label label = new Label(heading);
        label.setStyle("-fx-font-weight: bold; -fx-font-size: 15px;");
        VBox box = new VBox(6);
        box.getChildren().add(label);
        box.getChildren().addAll(content);
        box.setMaxWidth(480);
        return box;
    }

    private static HBox row(Button... buttons) {
        HBox row = new HBox(10, buttons);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    /** The key in groups of four so it is easier to read and type. */
    private static String groups(String secret) {
        return secret.replaceAll("(.{4})(?=.)", "$1 ");
    }
}
