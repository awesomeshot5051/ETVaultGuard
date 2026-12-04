package net.englandtechnologies.vaultApp.ui.admin;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ScrollPane;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

/**
 * Access Control: edit what each kind of account is allowed to do. The original offered Global,
 * Admin and Standard. Here the permissions live in two templates, so the choices are the Standard
 * template and the Admin template (SuperAdmin only, and it can never lose the right to manage
 * access). The SuperAdmin can also create named custom permission sets, which look the same. There is no "Global": it would overwrite both templates with the same values.
 *
 * <p>Changes reach signed-in users at their next keepalive.</p>
 */
public final class GlobalAccessWindow {

    private final Window owner;
    private final Session session;
    private final AdminApi admin;
    private final Runnable onActive;

    public GlobalAccessWindow(Window owner, Session session, AdminApi admin, Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.admin = admin;
        this.onActive = onActive;
    }

    public void show() {
        Stage stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.setTitle("Access Control");
        Icons.apply(stage);

        VBox root = new VBox(40);
        root.setPadding(new Insets(30));
        root.setAlignment(Pos.CENTER);
        root.getStyleClass().add("root");

        Button standard = new Button("Standard Access Control");
        standard.setOnAction(e -> open("user", "Standard"));
        root.getChildren().add(standard);
        if (session.user().role() == Role.SUPERADMIN) {
            Button adminButton = new Button("Admin Access Control");
            adminButton.setOnAction(e -> open("admin", "Admin"));
            root.getChildren().add(adminButton);
            Button custom = new Button("Custom Access Control");
            custom.setOnAction(e -> new CustomSetsWindow(stage, session, admin, onActive).showAndWait());
            root.getChildren().add(custom);
        }
        Button exit = new Button("Exit");
        exit.setOnAction(e -> stage.close());
        root.getChildren().add(exit);

        ScrollPane scroll = new ScrollPane(root);
        scroll.setFitToWidth(true);
        scroll.setFitToHeight(true); // otherwise the area below the buttons stays white
        scroll.getStyleClass().add("scroll-pane");
        Scene scene = new Scene(scroll, 420, 440);
        Styles.apply(scene, "Styles.css", "dashboard.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        stage.showAndWait();
    }

    private void open(String template, String label) {
        admin.templateAccess(session.token(), template).whenComplete((entries, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(owner, "Access Control", Messages.forAccountError(error));
                return;
            }
            AccessDialog.forTemplate(owner, label + " Permission Configuration", entries,
                    (name, granted) -> admin.setTemplateAccess(session.token(), template, granted), onActive).show();
        }));
    }
}
