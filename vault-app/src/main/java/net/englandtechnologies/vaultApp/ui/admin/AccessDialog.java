package net.englandtechnologies.vaultApp.ui.admin;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.ApiModels.AccessEntry;
import net.englandtechnologies.vaultApp.api.ApiModels.TemplateRef;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.Styles;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.function.BiFunction;

/**
 * The permission grid used by every access screen: Standard, Admin, a custom permission set, and
 * one user. A header, one check box per permission, Set and Exit.
 *
 * <p>Every box can be changed. For a user, a box that is on because of their template can still be
 * switched off: that takes the permission away from this user only (the template is not touched).
 * The text "(from template)" just says where an "on" comes from.</p>
 *
 * <p>Two optional extras: a name field at the top (creating a custom permission set), and a list of
 * custom permission sets (editing a user).</p>
 */
final class AccessDialog {

    /** Stores the permissions. Receives the name (the typed name when creating, else the title) and the keys that are on. */
    interface Saver extends BiFunction<String, Set<String>, CompletableFuture<Void>> {
    }

    /** Stores which custom sets the user has. */
    interface SetSaver extends java.util.function.Function<Set<String>, CompletableFuture<Void>> {
    }

    private final Window owner;
    private final String title;
    private final boolean nameEditable;
    private final List<AccessEntry> entries;
    private final List<TemplateRef> sets;
    private final Saver save;
    private final SetSaver saveSets;
    private final Runnable onActive;

    private AccessDialog(Window owner, String title, boolean nameEditable, List<AccessEntry> entries,
                         List<TemplateRef> sets, Saver save, SetSaver saveSets, Runnable onActive) {
        this.owner = owner;
        this.title = title;
        this.nameEditable = nameEditable;
        this.entries = entries;
        this.sets = sets;
        this.save = save;
        this.saveSets = saveSets;
        this.onActive = onActive;
    }

    /** An existing template (Standard, Admin or a custom set): a fixed title. */
    static AccessDialog forTemplate(Window owner, String title, List<AccessEntry> entries, Saver save, Runnable onActive) {
        return new AccessDialog(owner, title, false, entries, List.of(), save, null, onActive);
    }

    /** A new custom permission set: the title is a name field. */
    static AccessDialog forNewTemplate(Window owner, List<AccessEntry> entries, Saver save, Runnable onActive) {
        return new AccessDialog(owner, "Custom Permission Set", true, entries, List.of(), save, null, onActive);
    }

    /** One user: the grid, and (if there are any) the custom sets they can hold. */
    static AccessDialog forUser(Window owner, String title, List<AccessEntry> entries, List<TemplateRef> sets,
                                Saver save, SetSaver saveSets, Runnable onActive) {
        return new AccessDialog(owner, title, false, entries, sets, save, saveSets, onActive);
    }

    void show() {
        Stage stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.NONE);
        stage.setTitle(title);
        Icons.apply(stage);

        Node header;
        TextField nameField = null;
        if (nameEditable) {
            nameField = new TextField();
            nameField.setPromptText("Name this permission set");
            nameField.getStyleClass().add("text-field");
            nameField.setStyle("-fx-font-size: 22px; -fx-font-weight: bold;");
            nameField.setMaxWidth(520);
            header = nameField;
        } else {
            Label label = new Label(title);
            label.getStyleClass().add("login-title");
            header = label;
        }
        final TextField name = nameField;

        Map<String, CheckBox> boxes = new LinkedHashMap<>();
        GridPane grid = new GridPane();
        grid.setHgap(15);
        grid.setVgap(12);
        int row = 0;
        for (AccessEntry entry : entries) {
            String text = entry.description() == null || entry.description().isBlank() ? entry.key() : entry.description();
            CheckBox box = new CheckBox(text + (entry.custom() ? "  (custom)" : "") + (entry.fromTemplate() ? "  (from template)" : ""));
            box.getStyleClass().add("checkbox");
            box.setSelected(entry.granted());
            boxes.put(entry.key(), box);
            grid.add(box, 0, row++);
        }
        VBox content = new VBox(20, grid);
        content.getStyleClass().add("panel");
        content.setPadding(new Insets(20));

        Map<String, CheckBox> setBoxes = new LinkedHashMap<>();
        if (!sets.isEmpty()) {
            Label setsHeader = new Label("Custom permission sets");
            setsHeader.getStyleClass().add("label-bold");
            VBox setList = new VBox(8);
            for (TemplateRef set : sets) {
                CheckBox box = new CheckBox(set.name());
                box.getStyleClass().add("checkbox");
                box.setSelected(set.assigned());
                setBoxes.put(set.name(), box);
                setList.getChildren().add(box);
            }
            Label hint = new Label("A set adds its permissions to the user's own. Save the permissions above first; "
                    + "sets are applied after them.");
            hint.getStyleClass().add("info-label");
            hint.setMaxWidth(560);
            content.getChildren().addAll(setsHeader, setList, hint);
        }

        ScrollPane scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.setPrefHeight(480);
        scroll.getStyleClass().add("scroll-pane");

        Button set = new Button("Set");
        set.getStyleClass().add("button");
        Button exit = new Button("Exit");
        exit.getStyleClass().add("button");
        exit.setOnAction(e -> stage.close());
        set.setOnAction(e -> {
            String chosenName = name == null ? title : name.getText().trim();
            if (name != null && chosenName.isEmpty()) {
                Alerts.error(stage, "Permission Set", "Give the permission set a name.");
                return;
            }
            Set<String> granted = new TreeSet<>();
            boxes.forEach((key, box) -> {
                if (box.isSelected()) {
                    granted.add(key);
                }
            });
            Set<String> chosenSets = new TreeSet<>();
            setBoxes.forEach((key, box) -> {
                if (box.isSelected()) {
                    chosenSets.add(key);
                }
            });
            set.setDisable(true);
            CompletableFuture<Void> work = save.apply(chosenName, granted);
            if (saveSets != null && !setBoxes.isEmpty()) {
                // The permissions first, then the sets: the server stores only the difference to the
                // user's sets, so this order keeps what the screen showed.
                work = work.thenCompose(v -> saveSets.apply(chosenSets));
            }
            work.whenComplete((v, error) -> Platform.runLater(() -> {
                set.setDisable(false);
                if (error == null) {
                    Alerts.info(stage, "Success", "Access Control updated for: " + chosenName);
                    stage.close();
                } else {
                    Alerts.error(stage, "Error", Messages.forAccountError(error));
                }
            }));
        });
        HBox buttons = new HBox(20, set, exit);
        buttons.setAlignment(Pos.CENTER);

        VBox root = new VBox(25, header, scroll, buttons);
        root.setPadding(new Insets(30));
        root.setAlignment(Pos.TOP_CENTER);
        root.getStyleClass().add("root");
        Scene scene = new Scene(root, 760, 780);
        Styles.apply(scene, "Styles.css", "dashboard.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        stage.show();
    }
}
