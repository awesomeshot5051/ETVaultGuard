package net.englandtechnologies.vaultApp.ui.admin;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.util.function.Consumer;

/**
 * Change Username, laid out like the original: one field and Submit. The server normalizes the
 * name (lower case, 3 to 64 letters, digits or . _ - @ +) and refuses a name that is taken.
 */
public final class ChangeUsernameDialog {

    private final Window owner;
    private final Session session;
    private final AdminApi admin;
    private final Consumer<String> onChanged;
    private final Runnable onActive;

    /**
     * @param onChanged called on the FX thread with the new (canonical) username
     */
    public ChangeUsernameDialog(Window owner, Session session, AdminApi admin, Consumer<String> onChanged,
                                Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.admin = admin;
        this.onChanged = onChanged;
        this.onActive = onActive;
    }

    public void showAndWait() {
        Stage stage = new Stage();
        stage.setTitle("Change Username");
        Icons.apply(stage);
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.initOwner(owner);

        Label current = new Label("Current username: " + session.user().username());
        current.getStyleClass().add("info-label");
        Label label = new Label("New Username:");
        TextField field = new TextField();
        field.getStyleClass().add("text-field");
        Button submit = new Button("Submit");
        submit.getStyleClass().add("button");
        submit.setDefaultButton(true);

        submit.setOnAction(e -> {
            String name = field.getText().trim();
            if (name.isEmpty()) {
                Alerts.error(stage, "Error", "Username cannot be empty!");
                return;
            }
            submit.setDisable(true);
            admin.changeUsername(session.token(), name).whenComplete((canonical, error) -> Platform.runLater(() -> {
                if (error == null) {
                    onChanged.accept(canonical);
                    Alerts.info(stage, "Username Changed", "Your username is now " + canonical + ".");
                    stage.close();
                } else {
                    submit.setDisable(false);
                    Alerts.error(stage, "Error", Messages.forAccountError(error));
                }
            }));
        });

        VBox layout = new VBox(10, current, label, field, submit);
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(20));
        layout.getStyleClass().add("form-container");
        Scene scene = new Scene(layout, 350, 250);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        stage.showAndWait();
    }
}
