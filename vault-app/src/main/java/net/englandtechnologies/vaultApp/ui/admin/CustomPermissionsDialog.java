package net.englandtechnologies.vaultApp.ui.admin;

import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.TextField;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.ApiModels.AccessEntry;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.util.regex.Pattern;

/**
 * Custom permissions (SuperAdmin only): create a new permission, or delete one that was created
 * here. A new permission shows up in Standard Access Control, Admin Access Control and each user's
 * Manage Access, and in the signed-in user's allowed actions once granted. It does nothing by
 * itself until a feature checks it. The built-in permissions cannot be deleted.
 */
public final class CustomPermissionsDialog {

    /** Same rule the server applies: lower case words joined by dots, up to 60 characters. */
    private static final Pattern ACTION = Pattern.compile("[a-z][a-z0-9_]{0,23}(\\.[a-z][a-z0-9_]{0,23}){0,3}");

    private final Window owner;
    private final Session session;
    private final AdminApi admin;
    private final Runnable onActive;
    private final ListView<AccessEntry> list = new ListView<>();
    private Stage stage;

    public CustomPermissionsDialog(Window owner, Session session, AdminApi admin, Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.admin = admin;
        this.onActive = onActive;
    }

    public void showAndWait() {
        stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.setTitle("Custom Permissions");
        Icons.apply(stage);

        Label header = new Label("Custom Permissions");
        header.getStyleClass().add("login-title");
        Label hint = new Label("Create a permission, then grant it in Standard or Admin Access Control, or to one user "
                + "with Manage Access. Names are lower case words joined by dots, for example reports.view.");
        hint.getStyleClass().add("info-label");
        hint.setMaxWidth(520);

        list.setPrefHeight(220);
        list.setCellFactory(l -> new ListCell<>() {
            @Override
            protected void updateItem(AccessEntry e, boolean empty) {
                super.updateItem(e, empty);
                if (empty || e == null) {
                    setText(null);
                    setGraphic(null);
                    return;
                }
                Label text = new Label(e.key().substring("can.".length()) + "  -  " + e.description());
                Button delete = new Button("Delete");
                delete.setOnAction(ev -> delete(e));
                HBox row = new HBox(12, text, delete);
                row.setAlignment(Pos.CENTER_LEFT);
                setGraphic(row);
            }
        });

        TextField action = new TextField();
        action.setPromptText("Name, for example reports.view");
        action.getStyleClass().add("text-field");
        TextField description = new TextField();
        description.setPromptText("What it allows");
        description.getStyleClass().add("text-field");
        Button create = new Button("Create");
        create.getStyleClass().add("button");
        create.setDefaultButton(true);
        create.setOnAction(e -> {
            String name = action.getText().trim();
            String text = description.getText().trim();
            if (!ACTION.matcher(name).matches() || name.length() > 60) {
                Alerts.error(stage, "Custom Permissions", "The name must be lower case words made of letters, digits "
                        + "and underscores, joined by dots (for example reports.view).");
                return;
            }
            if (text.isEmpty()) {
                Alerts.error(stage, "Custom Permissions", "Describe what the permission allows.");
                return;
            }
            create.setDisable(true);
            admin.createPermission(session.token(), name, text).whenComplete((v, error) -> Platform.runLater(() -> {
                create.setDisable(false);
                if (error == null) {
                    action.clear();
                    description.clear();
                    reload();
                } else {
                    Alerts.error(stage, "Custom Permissions", Messages.forAccountError(error));
                }
            }));
        });
        Button close = new Button("Close");
        close.getStyleClass().add("button");
        close.setOnAction(e -> stage.close());

        VBox form = new VBox(10, action, description, new HBox(12, create, close));
        ((HBox) form.getChildren().getLast()).setAlignment(Pos.CENTER);
        VBox root = new VBox(15, header, hint, list, form);
        root.setPadding(new Insets(20));
        root.setAlignment(Pos.CENTER);
        root.getStyleClass().add("root");

        Scene scene = new Scene(root, 600, 560);
        Styles.apply(scene, "Styles.css", "dashboard.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        reload();
        stage.showAndWait();
    }

    private void reload() {
        admin.templateAccess(session.token(), "user").whenComplete((entries, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Custom Permissions", Messages.forAccountError(error));
                return;
            }
            list.setItems(FXCollections.observableArrayList(entries.stream().filter(AccessEntry::custom).toList()));
        }));
    }

    private void delete(AccessEntry entry) {
        String action = entry.key().substring("can.".length());
        if (!Alerts.confirm(stage, "Delete Permission", "Delete " + action + "?",
                "This also removes it from every template and user that has it. It cannot be undone.")) {
            return;
        }
        admin.deletePermission(session.token(), action).whenComplete((v, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Custom Permissions", Messages.forAccountError(error));
            }
            reload();
        }));
    }
}
