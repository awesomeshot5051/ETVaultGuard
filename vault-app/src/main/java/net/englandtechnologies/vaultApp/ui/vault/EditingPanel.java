package net.englandtechnologies.vaultApp.ui.vault;

import javafx.animation.Animation;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import javafx.stage.Window;
import javafx.util.Duration;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Styles;
import net.englandtechnologies.vaultApp.vault.EditSessions;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.ExecutorService;

/**
 * The files that are open in other programs. Each is a decrypted copy that is saved back into the vault by itself
 * when the other program saves. Done saves what is pending and removes the copy. Discard removes it without saving.
 */
public final class EditingPanel {

    private static final DateTimeFormatter CLOCK = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final Window owner;
    private final EditSessions sessions;
    private final ExecutorService worker;
    private final Runnable onActive;
    private final TableView<EditSessions.Session> table = new TableView<>();
    private final Timeline refresher = new Timeline(new KeyFrame(Duration.seconds(1), e -> refresh()));
    private Stage stage;

    public EditingPanel(Window owner, EditSessions sessions, ExecutorService worker, Runnable onActive) {
        this.owner = owner;
        this.sessions = sessions;
        this.worker = worker;
        this.onActive = onActive;
        refresher.setCycleCount(Animation.INDEFINITE);
    }

    public boolean isShowing() {
        return stage != null && stage.isShowing();
    }

    public void show() {
        if (isShowing()) {
            stage.toFront();
            refresh();
            return;
        }
        stage = new Stage();
        stage.initOwner(owner);
        stage.setTitle("Files Open in Other Programs");
        Icons.apply(stage);

        Label explain = new Label("These files are open in other programs as temporary decrypted copies. "
                + "Changes are saved back into the vault by themselves. Press Done when you have closed the program: "
                + "that saves anything pending and removes the copy.");
        explain.setWrapText(true);

        TableColumn<EditSessions.Session, String> name = new TableColumn<>("File");
        name.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().name()));
        name.setPrefWidth(280);
        TableColumn<EditSessions.Session, String> state = new TableColumn<>("State");
        state.setCellValueFactory(c -> new SimpleStringProperty(describe(c.getValue())));
        state.setPrefWidth(380);
        table.getColumns().addAll(List.of(name, state));
        table.setPlaceholder(new Label("Nothing is open in another program."));
        VBox.setVgrow(table, Priority.ALWAYS);

        Button done = new Button("Done");
        done.setOnAction(e -> finishSelected());
        Button discard = new Button("Discard Changes");
        discard.setOnAction(e -> discardSelected());
        Button again = new Button("Open Again");
        again.setOnAction(e -> openAgain());
        Button close = new Button("Close");
        close.setOnAction(e -> stage.close());
        HBox buttons = new HBox(8, done, discard, again, close);
        buttons.setAlignment(Pos.CENTER_RIGHT);

        VBox root = new VBox(10, explain, table, buttons);
        root.setPadding(new Insets(12));
        Scene scene = new Scene(root, 720, 380);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(javafx.scene.input.InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        stage.setOnHidden(e -> refresher.stop());
        refresh();
        refresher.play();
        stage.show();
    }

    public void refresh() {
        List<EditSessions.Session> now = sessions.sessions();
        EditSessions.Session selected = table.getSelectionModel().getSelectedItem();
        table.setItems(FXCollections.observableArrayList(now));
        if (selected != null && now.contains(selected)) {
            table.getSelectionModel().select(selected);
        }
        table.refresh();
    }

    private static String describe(EditSessions.Session s) {
        if (s.problem() != null) {
            return s.problem();
        }
        if (s.hasUnsavedChanges()) {
            return "Changes will be saved in a moment";
        }
        return s.lastSavedAt() == null ? "Open, no changes yet" : "Saved " + CLOCK.format(s.lastSavedAt());
    }

    private EditSessions.Session selected() {
        EditSessions.Session s = table.getSelectionModel().getSelectedItem();
        if (s == null) {
            Alerts.info(stage, "Files Open in Other Programs", "Select a file in the list first.");
        }
        return s;
    }

    private void finishSelected() {
        EditSessions.Session s = selected();
        if (s == null) {
            return;
        }
        worker.submit(() -> {
            boolean ok = sessions.finish(s);
            Platform.runLater(() -> {
                refresh();
                if (!ok) {
                    Alerts.error(stage, "Could Not Finish", "The changes to \"" + s.name() + "\" could not be saved into the vault. "
                            + "The temporary copy was kept so nothing is lost. " + (s.problem() == null ? "" : s.problem()));
                }
            });
        });
    }

    private void discardSelected() {
        EditSessions.Session s = selected();
        if (s == null) {
            return;
        }
        String extra = s.hasUnsavedChanges() ? "\n\nIt has changes that are not in the vault yet. They will be lost." : "";
        if (Alerts.confirm(stage, "Discard Changes", "Remove the temporary copy of \"" + s.name() + "\" without saving?",
                "Changes already saved into the vault stay there." + extra)) {
            worker.submit(() -> {
                sessions.discard(s);
                Platform.runLater(this::refresh);
            });
        }
    }

    private void openAgain() {
        EditSessions.Session s = selected();
        if (s == null) {
            return;
        }
        worker.submit(() -> {
            try {
                sessions.open(s.entryId());
            } catch (Exception e) {
                Platform.runLater(() -> Alerts.error(stage, "Cannot Open", Errors.message(e)));
            }
        });
    }
}
