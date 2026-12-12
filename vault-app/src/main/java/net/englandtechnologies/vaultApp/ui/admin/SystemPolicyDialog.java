package net.englandtechnologies.vaultApp.ui.admin;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.passwords.PasswordPolicy;
import net.englandtechnologies.passwords.PasswordStrength;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.util.function.Consumer;

/**
 * System Configuration: the global password policy (strength, composition rules, length and how
 * long a password may be used), in the same four sections as the original. The server stores it
 * and hands it to every client, which enforces it when a password is chosen. Only the SuperAdmin
 * can change it. Lengths cannot go outside 12 to 128.
 */
public final class SystemPolicyDialog {

    private static final String MFA_NONE = "Nobody (each person chooses)";
    private static final String MFA_ADMINS = "Admins and the SuperAdmin";
    private static final String MFA_ALL = "Everyone";
    private static final String REGISTRATION_OFF = "Nobody (off)";
    private static final String REGISTRATION_APPROVAL = "Anyone, an admin approves first";
    private static final String REGISTRATION_OPEN = "Anyone, active at once";

    private final Window owner;
    private final Session session;
    private final AdminApi admin;
    private final PasswordPolicy current;
    private final String currentRegistration;
    private final net.englandtechnologies.vaultApp.api.ApiModels.MfaPolicy currentMfa;
    private final Consumer<PasswordPolicy> onSaved;
    private final Runnable onActive;

    /**
     * @param current  the policy as the server last reported it
     * @param registration who may register themselves now: DISABLED, APPROVAL or OPEN
     * @param onSaved  called on the FX thread with the policy that was saved
     */
    public SystemPolicyDialog(Window owner, Session session, AdminApi admin, PasswordPolicy current,
                              String registration, net.englandtechnologies.vaultApp.api.ApiModels.MfaPolicy mfa,
                              Consumer<PasswordPolicy> onSaved, Runnable onActive) {
        this.currentMfa = mfa;
        this.owner = owner;
        this.session = session;
        this.admin = admin;
        this.current = current;
        this.currentRegistration = registration;
        this.onSaved = onSaved;
        this.onActive = onActive;
    }

    public void showAndWait() {
        Stage stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.setTitle("System Configuration");
        Icons.apply(stage);

        Label header = new Label("Global Security Policy");
        header.getStyleClass().add("login-title");

        TextField entropy = new TextField(Integer.toString(current.minEntropyBits()));
        entropy.getStyleClass().add("text-field");
        Label preview = new Label();
        preview.getStyleClass().add("info-label");
        entropy.textProperty().addListener((o, a, b) -> preview.setText(levelText(b)));
        preview.setText(levelText(entropy.getText()));

        CheckBox upper = new CheckBox("Require Uppercase (A-Z)");
        upper.getStyleClass().add("checkbox");
        upper.setSelected(current.requireUppercase());
        CheckBox number = new CheckBox("Require Number (0-9)");
        number.getStyleClass().add("checkbox");
        number.setSelected(current.requireNumber());
        CheckBox special = new CheckBox("Require Special Char (!@#)");
        special.getStyleClass().add("checkbox");
        special.setSelected(current.requireSpecial());
        TextField min = new TextField(Integer.toString(current.minLength()));
        min.getStyleClass().add("text-field");
        TextField max = new TextField(Integer.toString(current.maxLength()));
        max.getStyleClass().add("text-field");
        TextField expiration = new TextField(Integer.toString(current.expirationDays()));
        expiration.getStyleClass().add("text-field");

        GridPane grid = new GridPane();
        grid.setHgap(12);
        grid.setVgap(12);
        grid.setAlignment(Pos.CENTER);
        int r = 0;
        grid.add(section("Password Entropy"), 0, r++, 2, 1);
        grid.add(new Label("Min Entropy Bits:"), 0, r);
        grid.add(entropy, 1, r++);
        grid.add(preview, 1, r++);
        grid.add(section("Composition Rules"), 0, r++, 2, 1);
        grid.add(upper, 0, r++, 2, 1);
        grid.add(number, 0, r++, 2, 1);
        grid.add(special, 0, r++, 2, 1);
        grid.add(new Label("Min Length (12-128):"), 0, r);
        grid.add(min, 1, r++);
        grid.add(new Label("Max Length (12-128):"), 0, r);
        grid.add(max, 1, r++);
        grid.add(section("Security Lifecycle"), 0, r++, 2, 1);
        grid.add(new Label("Expiration (Days, 0 = never):"), 0, r);
        grid.add(expiration, 1, r++);

        ComboBox<String> registration = new ComboBox<>();
        registration.getStyleClass().add("combo-box");
        registration.getItems().addAll(REGISTRATION_OFF, REGISTRATION_APPROVAL, REGISTRATION_OPEN);
        registration.setValue(switch (currentRegistration) {
            case "APPROVAL" -> REGISTRATION_APPROVAL;
            case "OPEN" -> REGISTRATION_OPEN;
            default -> REGISTRATION_OFF;
        });
        grid.add(section("Self-registration"), 0, r++, 2, 1);
        grid.add(new Label("Who can create an account:"), 0, r);
        grid.add(registration, 1, r++);

        ComboBox<String> mfaRequired = new ComboBox<>();
        mfaRequired.getStyleClass().add("combo-box");
        mfaRequired.getItems().addAll(MFA_NONE, MFA_ADMINS, MFA_ALL);
        mfaRequired.setValue(switch (currentMfa.requiredFor()) {
            case "ADMINS" -> MFA_ADMINS;
            case "ALL" -> MFA_ALL;
            default -> MFA_NONE;
        });
        CheckBox passkeyLogin = new CheckBox("Enable passwordless sign in (people can sign in with a passkey instead of the password)");
        passkeyLogin.getStyleClass().add("checkbox");
        passkeyLogin.setSelected(currentMfa.passkeyLoginAllowed());
        grid.add(section("Two-Step Verification"), 0, r++, 2, 1);
        grid.add(new Label("Required for:"), 0, r);
        grid.add(mfaRequired, 1, r++);
        grid.add(passkeyLogin, 0, r++, 2, 1);
        Label mfaNote = new Label("Someone who is required to use it but has not set it up can sign in only to set it up. "
                + "Passkeys need the server's web address to be configured. You can also require it for a single person "
                + "in Manage Users.");
        mfaNote.setWrapText(true);
        mfaNote.setMaxWidth(560);
        mfaNote.getStyleClass().add("info-label");
        grid.add(mfaNote, 0, r++, 2, 1);

        Button save = new Button("Save");
        save.getStyleClass().add("button");
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("button");
        cancel.setOnAction(e -> stage.close());
        save.setOnAction(e -> {
            PasswordPolicy policy;
            try {
                policy = new PasswordPolicy(Integer.parseInt(min.getText().trim()), Integer.parseInt(max.getText().trim()),
                        upper.isSelected(), number.isSelected(), special.isSelected(),
                        Integer.parseInt(entropy.getText().trim()), Integer.parseInt(expiration.getText().trim()));
            } catch (NumberFormatException ex) {
                Alerts.error(stage, "Invalid Input", "Lengths, entropy and expiration must be whole numbers.");
                return;
            }
            if (policy.minLength() < PasswordPolicy.FLOOR_LENGTH || policy.maxLength() > PasswordPolicy.CEILING_LENGTH
                    || policy.minLength() > policy.maxLength() || policy.minEntropyBits() < 0
                    || policy.minEntropyBits() > 256 || policy.expirationDays() < 0 || policy.expirationDays() > 3650) {
                Alerts.error(stage, "Invalid Input", "Lengths must be 12 to 128 (min not above max), entropy 0 to 256, "
                        + "expiration 0 to 3650 days.");
                return;
            }
            String mode = REGISTRATION_APPROVAL.equals(registration.getValue()) ? "APPROVAL"
                    : REGISTRATION_OPEN.equals(registration.getValue()) ? "OPEN" : "DISABLED";
            var mfaPolicy = new net.englandtechnologies.vaultApp.api.ApiModels.MfaPolicy(
                    MFA_ALL.equals(mfaRequired.getValue()) ? "ALL" : MFA_ADMINS.equals(mfaRequired.getValue()) ? "ADMINS" : "NONE",
                    passkeyLogin.isSelected());
            save.setDisable(true);
            admin.setPolicy(session.token(), policy)
                    .thenCompose(v -> mode.equals(currentRegistration) ? java.util.concurrent.CompletableFuture.<Void>completedFuture(null)
                            : admin.setRegistrationMode(session.token(), mode))
                    .thenCompose(v -> mfaPolicy.equals(currentMfa) ? java.util.concurrent.CompletableFuture.<Void>completedFuture(null)
                            : admin.setMfaPolicy(session.token(), mfaPolicy))
                    .whenComplete((v, error) -> Platform.runLater(() -> {
                if (error == null) {
                    onSaved.accept(policy);
                    Alerts.info(stage, "System Policy", "System Policy Updated Successfully.");
                    stage.close();
                } else {
                    save.setDisable(false);
                    Alerts.error(stage, "Error", Messages.forAccountError(error));
                }
            }));
        });
        HBox buttons = new HBox(20, save, cancel);
        buttons.setAlignment(Pos.CENTER);

        VBox panel = new VBox(20, grid);
        panel.getStyleClass().add("panel");
        panel.setPadding(new Insets(20));
        VBox root = new VBox(20, header, panel, buttons);
        root.setPadding(new Insets(25));
        root.setAlignment(Pos.CENTER);
        root.getStyleClass().add("root");

        Scene scene = new Scene(root, 660, 960);
        Styles.apply(scene, "Styles.css", "dashboard.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        stage.showAndWait();
    }

    private static Label section(String text) {
        Label label = new Label(text);
        label.getStyleClass().add("label-bold");
        return label;
    }

    private static String levelText(String bits) {
        try {
            return "Level: " + PasswordStrength.getLevel(Integer.parseInt(bits.trim()));
        } catch (NumberFormatException e) {
            return "Enter a whole number of bits.";
        }
    }
}
