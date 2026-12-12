package net.englandtechnologies.vaultApp.ui.admin;

import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.beans.property.StringProperty;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.cell.ComboBoxTableCell;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.ApiModels.UserSummary;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/**
 * Manage Users, laid out like the original user list: Name, Username, Last Login, Group, Status,
 * Delete and Manage Access, then Update and Exit. A column shows only if the user has the matching
 * permission. The server decides what is really allowed (for example only the SuperAdmin can
 * change or delete an admin); a refusal is shown and the list is reloaded.
 *
 * <p>Differences from the original: the Default group is gone, other people's full names are still
 * hidden ("***"), and the per-user password expiration column is replaced by the system-wide
 * expiration in System Configuration.</p>
 */
public final class UserListWindow {

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());

    /** One table row. Edits happen on the properties; the original values tell what changed. */
    private static final class Row {
        final String id;
        final String username;
        final String displayName;
        final Role role;
        final String lastLogin;
        final StringProperty group;
        final StringProperty status;
        boolean mfaRequired;
        final boolean mfaEnabled;
        final String originalGroup;
        final String originalStatus;

        Row(UserSummary u) {
            this.id = u.id();
            this.username = u.username();
            this.displayName = u.displayName();
            this.role = u.role();
            this.mfaRequired = u.mfaRequired();
            this.mfaEnabled = u.mfaEnabled();
            this.lastLogin = u.lastLoginAt() == null ? "Never / hidden" : TIME.format(Instant.ofEpochMilli(u.lastLoginAt()));
            this.originalGroup = groupName(u.role());
            this.originalStatus = u.isEnabled() ? "Enabled" : "PENDING".equals(u.status()) ? "Pending" : "Disabled";
            this.group = new SimpleStringProperty(originalGroup);
            this.status = new SimpleStringProperty(originalStatus);
        }

        boolean modified() {
            return !originalGroup.equals(group.get()) || !originalStatus.equals(status.get());
        }
    }

    private static String groupName(Role role) {
        return switch (role) {
            case ADMIN -> "Admin";
            case SUPERADMIN -> "SuperAdmin";
            case USER -> "Standard";
        };
    }

    private final Window owner;
    private final Session session;
    private final AdminApi admin;
    private final Runnable onActive;
    private final java.util.function.Consumer<UserSummary> manageAccess;
    private final Runnable requestOwnDeletion;

    private final TableView<Row> table = new TableView<>();
    private Stage stage;

    /**
     * @param manageAccess       opens the per-user access screen
     * @param requestOwnDeletion starts the deletion-request flow (a user cannot delete themselves here)
     */
    public UserListWindow(Window owner, Session session, AdminApi admin,
                          java.util.function.Consumer<UserSummary> manageAccess, Runnable requestOwnDeletion,
                          Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.admin = admin;
        this.manageAccess = manageAccess;
        this.requestOwnDeletion = requestOwnDeletion;
        this.onActive = onActive;
    }

    public void show() {
        stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.setTitle("User List");
        Icons.apply(stage);

        List<TableColumn<Row, ?>> columns = new ArrayList<>();
        var actions = session.allowedActions();

        TableColumn<Row, String> name = new TableColumn<>("Name");
        // Other people's full names stay hidden, as in the original.
        name.setCellValueFactory(cd -> new SimpleStringProperty(
                cd.getValue().id.equals(session.user().id()) ? cd.getValue().displayName : "***"));
        columns.add(name);

        TableColumn<Row, String> username = new TableColumn<>("Username");
        username.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().username));
        columns.add(username);

        if (actions.contains("users.view_last_login")) {
            TableColumn<Row, String> last = new TableColumn<>("Last Login");
            last.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().lastLogin));
            columns.add(last);
        }

        if (actions.contains("users.manage")) {
            TableColumn<Row, String> group = new TableColumn<>("Group");
            group.setCellValueFactory(cd -> cd.getValue().group);
            group.setCellFactory(ComboBoxTableCell.forTableColumn("Standard", "Admin"));
            group.setOnEditCommit(evt -> {
                Row row = evt.getRowValue();
                if (row.role == Role.SUPERADMIN) {
                    Alerts.error(stage, "Error", "The SuperAdmin's group cannot be changed.");
                } else if (row.id.equals(session.user().id())) {
                    Alerts.error(stage, "Error", "Cannot change your own Group!\nContact another admin.");
                } else {
                    row.group.set(evt.getNewValue());
                }
                table.refresh();
            });
            columns.add(group);
        }

        if (actions.contains("users.set_status")) {
            TableColumn<Row, String> status = new TableColumn<>("Status");
            status.setCellValueFactory(cd -> cd.getValue().status);
            status.setCellFactory(ComboBoxTableCell.forTableColumn("Enabled", "Disabled"));
            status.setOnEditCommit(evt -> {
                Row row = evt.getRowValue();
                if (row.role == Role.SUPERADMIN || row.id.equals(session.user().id())) {
                    Alerts.error(stage, "Error", "That account's status cannot be changed here.");
                } else {
                    row.status.set(evt.getNewValue());
                }
                table.refresh();
            });
            columns.add(status);
        }

        if (actions.contains("users.delete")) {
            columns.add(buttonColumn("Delete", "Delete", this::delete));
        }
        if (actions.contains("access.manage")) {
            TableColumn<Row, Void> access = buttonColumn("Manage Access", "Manage Access", row -> {
                if (row.role == Role.SUPERADMIN || row.id.equals(session.user().id())) {
                    Alerts.error(stage, "Error", "Access for that account cannot be changed here.");
                } else {
                    manageAccess.accept(new UserSummary(row.id, row.username, row.displayName, row.role, "", null));
                }
            });
            access.setMinWidth(140);
            access.setPrefWidth(160);
            columns.add(access);
        }

        if (actions.contains("users.manage")) {
            TableColumn<Row, String> twoStep = new TableColumn<>("2FA");
            twoStep.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().mfaEnabled
                    ? (cd.getValue().mfaRequired ? "On (required)" : "On")
                    : (cd.getValue().mfaRequired ? "Required, not set up" : "Off")));
            twoStep.setMinWidth(120);
            twoStep.setPrefWidth(140);
            columns.add(twoStep);
            TableColumn<Row, Void> require = buttonColumn("Require 2FA", "Change", this::changeRequirement);
            require.setMinWidth(100);
            require.setPrefWidth(110);
            columns.add(require);
        }

        if (actions.contains("users.manage")) {
            TableColumn<Row, Void> reset = buttonColumn("Two-Step", "Reset 2FA", this::resetSecondFactors);
            reset.setMinWidth(110);
            reset.setPrefWidth(120);
            columns.add(reset);
        }

        table.getColumns().setAll(columns);
        table.setEditable(true);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_ALL_COLUMNS);
        table.getStyleClass().add("user-table");

        Button update = new Button("Update Database");
        update.getStyleClass().add("button");
        update.setOnAction(e -> saveChanges(update));
        Button exit = new Button("Exit");
        exit.getStyleClass().add("button");
        exit.setOnAction(e -> stage.close());
        HBox buttons = new HBox(12, update, exit);
        buttons.setAlignment(Pos.CENTER);
        buttons.setPadding(new Insets(10));

        BorderPane root = new BorderPane();
        root.setCenter(table);
        root.setBottom(buttons);
        Scene scene = new Scene(root, 1100, 650);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);

        reload();
        stage.showAndWait();
    }

    private void reload() {
        admin.listUsers(session.token()).whenComplete((list, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "User List", Messages.forAccountError(error));
                return;
            }
            table.setItems(FXCollections.observableArrayList(list.stream().map(Row::new).toList()));
        }));
    }

    private void saveChanges(Button update) {
        List<CompletableFuture<Void>> calls = new ArrayList<>();
        for (Row row : table.getItems()) {
            if (!row.modified()) {
                continue;
            }
            Role role = row.originalGroup.equals(row.group.get()) ? null : "Admin".equals(row.group.get()) ? Role.ADMIN : Role.USER;
            String status = row.originalStatus.equals(row.status.get()) ? null : "Enabled".equals(row.status.get()) ? "ACTIVE" : "DISABLED";
            calls.add(admin.updateUser(session.token(), row.id, role, status));
        }
        if (calls.isEmpty()) {
            Alerts.info(stage, "User List", "Nothing to update.");
            return;
        }
        update.setDisable(true);
        CompletableFuture.allOf(calls.toArray(new CompletableFuture<?>[0])).whenComplete((v, error) -> Platform.runLater(() -> {
            update.setDisable(false);
            if (error == null) {
                Alerts.info(stage, "User List", "Users updated.");
            } else {
                Alerts.error(stage, "User List", Messages.forAccountError(error));
            }
            reload();
        }));
    }

    private void delete(Row row) {
        if (row.id.equals(session.user().id())) {
            // You cannot delete your own account here; ask an admin instead, as the original did.
            if (Alerts.confirm(stage, "Account Deletion", "You cannot delete your own account.",
                    "Would you like to request deletion from an admin?")) {
                requestOwnDeletion.run();
            }
            return;
        }
        if (!Alerts.confirm(stage, "Delete User", "Delete " + row.username + "?",
                "This permanently removes the account. It cannot be undone.")) {
            return;
        }
        admin.deleteUser(session.token(), row.id).whenComplete((v, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Delete User", Messages.forAccountError(error));
            }
            reload();
        }));
    }

    private static final String REQUIRE = "Require two-step verification";
    private static final String DO_NOT_REQUIRE = "Stop requiring it";

    private void changeRequirement(Row row) {
        if (row.role == Role.SUPERADMIN || row.id.equals(session.user().id())) {
            Alerts.error(stage, "Error", "Two-step verification cannot be required of that account here. The SuperAdmin "
                    + "can require it for all admins in System Configuration.");
            return;
        }
        String choice = Alerts.choose(stage, "Two-Step Verification", "For " + row.username,
                "They will be asked to set it up the next time they sign in. Choose:",
                java.util.List.of(REQUIRE, DO_NOT_REQUIRE)).orElse(null);
        if (choice == null) {
            return;
        }
        boolean required = REQUIRE.equals(choice);
        admin.setMfaRequirement(session.token(), row.id, required).whenComplete((v, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Two-Step Verification", Messages.forAccountError(error));
            } else {
                row.mfaRequired = required;
                table.refresh();
            }
        }));
    }

    /**
     * For a person who lost their phone and recovery codes. Removes every second factor; the password stays.
     */
    private void resetSecondFactors(Row row) {
        if (row.role == Role.SUPERADMIN || row.id.equals(session.user().id())) {
            Alerts.error(stage, "Error", "That account's two-step verification cannot be reset here.");
            return;
        }
        if (!Alerts.confirm(stage, "Reset Two-Step Verification", "Reset it for " + row.username + "?",
                "Their authenticator app, passkeys and recovery codes are removed. They sign in with the password "
                        + "alone until they set them up again. Only do this once you are sure it is really them.")) {
            return;
        }
        admin.resetSecondFactors(session.token(), row.id).whenComplete((v, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(stage, "Reset Two-Step Verification", Messages.forAccountError(error));
            } else {
                Alerts.info(stage, "Reset Two-Step Verification", "Done. " + row.username + " can sign in with the password alone.");
            }
        }));
    }

    private TableColumn<Row, Void> buttonColumn(String header, String label, java.util.function.Consumer<Row> action) {
        TableColumn<Row, Void> column = new TableColumn<>(header);
        column.setMinWidth(100);
        column.setPrefWidth(120);
        column.setCellFactory(tc -> new TableCell<>() {
            private final Button button = new Button(label);

            {
                button.setOnAction(e -> action.accept(getTableView().getItems().get(getIndex())));
            }

            @Override
            protected void updateItem(Void item, boolean empty) {
                super.updateItem(item, empty);
                if (empty) {
                    setGraphic(null);
                } else {
                    setGraphic(button);
                    setAlignment(Pos.CENTER);
                }
            }
        });
        return column;
    }
}
