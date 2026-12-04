package net.englandtechnologies.vaultApp.ui.admin;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.ApiException;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.ApiModels.UserSummary;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.api.SwitchUserService;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.util.function.Consumer;

/**
 * Switch User (SuperAdmin only). The original asked for the admin password and then for the user;
 * this asks for both at once. The server checks the password again, only the SuperAdmin may do it,
 * and the SuperAdmin cannot switch to themselves, to a disabled account or to another SuperAdmin.
 */
public final class SwitchUserDialog {

    private final Window owner;
    private final Session session;
    private final AdminApi admin;
    private final SwitchUserService switcher;
    private final Consumer<Session> onSwitched;
    private final Runnable onActive;

    /**
     * @param onSwitched called on the FX thread with the session for the target user
     */
    public SwitchUserDialog(Window owner, Session session, AdminApi admin, SwitchUserService switcher,
                            Consumer<Session> onSwitched, Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.admin = admin;
        this.switcher = switcher;
        this.onSwitched = onSwitched;
        this.onActive = onActive;
    }

    public void showAndWait() {
        Stage stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.setTitle("Switch User");
        Icons.apply(stage);

        Label userLabel = new Label("Choose a user to switch to:");
        ComboBox<UserSummary> users = new ComboBox<>();
        users.getStyleClass().add("combo-box");
        users.setPrefWidth(240);
        users.setCellFactory(list -> new javafx.scene.control.ListCell<>() {
            @Override
            protected void updateItem(UserSummary u, boolean empty) {
                super.updateItem(u, empty);
                setText(empty || u == null ? null : u.username());
            }
        });
        users.setButtonCell(users.getCellFactory().call(null));

        Label passLabel = new Label("Enter your password to confirm:");
        PasswordField password = new PasswordField();
        password.getStyleClass().add("text-field");
        password.setMaxWidth(240);
        Button switchButton = new Button("Switch User");
        switchButton.getStyleClass().add("button");
        switchButton.setDefaultButton(true);
        switchButton.setDisable(true);

        admin.listUsers(session.token()).whenComplete((list, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Switch User", Messages.forAccountError(error));
                stage.close();
                return;
            }
            list.stream()
                    .filter(u -> u.role() != Role.SUPERADMIN && u.isEnabled() && !u.id().equals(session.user().id()))
                    .forEach(users.getItems()::add);
            switchButton.setDisable(false);
        }));

        switchButton.setOnAction(e -> {
            UserSummary target = users.getValue();
            if (target == null) {
                Alerts.error(stage, "Switch User", "Please select a user.");
                return;
            }
            if (password.getText().isEmpty()) {
                Alerts.error(stage, "Switch User", "Enter your password.");
                return;
            }
            char[] chars = password.getText().toCharArray();
            password.clear();
            switchButton.setDisable(true);
            switcher.switchTo(session, target.id(), chars).whenComplete((switched, error) -> Platform.runLater(() -> {
                if (error == null) {
                    stage.close();
                    onSwitched.accept(switched);
                    return;
                }
                switchButton.setDisable(false);
                Throwable cause = Messages.unwrap(error);
                if (cause instanceof ApiException api && api.kind() == ApiException.Kind.INVALID_CREDENTIALS) {
                    Alerts.error(stage, "Switch User", "Incorrect password!");
                } else {
                    Alerts.error(stage, "Switch User", Messages.forAccountError(error));
                }
            }));
        });

        VBox layout = new VBox(10, userLabel, users, passLabel, password, switchButton);
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(20));
        layout.getStyleClass().add("form-container");
        Scene scene = new Scene(layout, 340, 300);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        stage.showAndWait();
    }
}
