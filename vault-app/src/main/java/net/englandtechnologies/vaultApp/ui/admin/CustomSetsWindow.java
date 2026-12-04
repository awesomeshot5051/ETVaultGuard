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
import javafx.scene.input.InputEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.ApiModels.TemplateRef;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

/**
 * Custom Access Control (SuperAdmin): your own named permission sets. Each one opens in the same
 * permission grid as Standard and Admin, with a name you choose at the top when creating it. A set is
 * given to a user from that user's Manage Access, on top of their normal role.
 *
 * <p>"New Permission..." creates a brand new permission (a name like reports.view) that can then be
 * ticked in any grid.</p>
 */
public final class CustomSetsWindow {

    private final Window owner;
    private final Session session;
    private final AdminApi admin;
    private final Runnable onActive;
    private final ListView<TemplateRef> list = new ListView<>();
    private Stage stage;

    public CustomSetsWindow(Window owner, Session session, AdminApi admin, Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.admin = admin;
        this.onActive = onActive;
    }

    public void showAndWait() {
        stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.setTitle("Custom Access Control");
        Icons.apply(stage);

        Label header = new Label("Custom Permission Sets");
        header.getStyleClass().add("login-title");
        Label hint = new Label("Create a named set of permissions, then give it to users from Manage Access.");
        hint.getStyleClass().add("info-label");

        list.setPrefHeight(260);
        list.setCellFactory(l -> new ListCell<>() {
            @Override
            protected void updateItem(TemplateRef set, boolean empty) {
                super.updateItem(set, empty);
                if (empty || set == null) {
                    setGraphic(null);
                    return;
                }
                Label name = new Label(set.name());
                name.setPrefWidth(280);
                Button edit = new Button("Edit");
                edit.setOnAction(e -> edit(set.name()));
                Button delete = new Button("Delete");
                delete.setOnAction(e -> delete(set.name()));
                HBox row = new HBox(12, name, edit, delete);
                row.setAlignment(Pos.CENTER_LEFT);
                setGraphic(row);
            }
        });

        Button create = new Button("New Custom Permission Set");
        create.getStyleClass().add("button");
        create.setOnAction(e -> createNew());
        Button permission = new Button("New Permission...");
        permission.getStyleClass().add("button");
        permission.setOnAction(e -> new CustomPermissionsDialog(stage, session, admin, onActive).showAndWait());
        Button close = new Button("Close");
        close.getStyleClass().add("button");
        close.setOnAction(e -> stage.close());
        HBox buttons = new HBox(12, create, permission, close);
        buttons.setAlignment(Pos.CENTER);

        VBox root = new VBox(15, header, hint, list, buttons);
        root.setPadding(new Insets(20));
        root.setAlignment(Pos.CENTER);
        root.getStyleClass().add("root");
        Scene scene = new Scene(root, 700, 520);
        Styles.apply(scene, "Styles.css", "dashboard.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        reload();
        stage.showAndWait();
    }

    private void reload() {
        admin.listTemplates(session.token()).whenComplete((sets, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Custom Access Control", Messages.forAccountError(error));
                return;
            }
            list.setItems(FXCollections.observableArrayList(
                    sets.stream().filter(s -> !s.name().equals("user") && !s.name().equals("admin")).toList()));
        }));
    }

    /**
     * Opens the grid with a name field at the top, pre-filled with the Standard permissions that are
     * active now, so a new set starts from something real and only the differences need changing.
     */
    private void createNew() {
        admin.templateAccess(session.token(), "user").whenComplete((entries, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Custom Access Control", Messages.forAccountError(error));
                return;
            }
            AccessDialog.forNewTemplate(stage, entries, (name, granted) ->
                    admin.createTemplate(session.token(), name, granted).thenRun(() -> Platform.runLater(this::reload)),
                    onActive).show();
        }));
    }

    private void edit(String name) {
        admin.templateAccess(session.token(), name).whenComplete((entries, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Custom Access Control", Messages.forAccountError(error));
                return;
            }
            AccessDialog.forTemplate(stage, name, entries, (n, granted) ->
                    admin.setTemplateAccess(session.token(), name, granted), onActive).show();
        }));
    }

    private void delete(String name) {
        if (!Alerts.confirm(stage, "Delete Permission Set", "Delete " + name + "?",
                "Every user who has this set loses its permissions. It cannot be undone.")) {
            return;
        }
        admin.deleteTemplate(session.token(), name).whenComplete((v, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Custom Access Control", Messages.forAccountError(error));
            }
            reload();
        }));
    }
}
