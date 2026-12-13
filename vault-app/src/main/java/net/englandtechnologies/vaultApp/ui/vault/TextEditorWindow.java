package net.englandtechnologies.vaultApp.ui.vault;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.input.InputEvent;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyCodeCombination;
import javafx.scene.input.KeyCombination;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.crypto.vault.VaultEntry;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Styles;
import net.englandtechnologies.vaultApp.vault.TextDocument;
import net.englandtechnologies.vaultApp.vault.VaultStore;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * The built-in text editor. It reads the file into memory, edits it there, and encrypts it back on Save, so no
 * decrypted copy is ever written to disk. Line endings and a byte order mark are kept as they were.
 */
public final class TextEditorWindow {

    /** Files larger than this are not opened here (a text control chokes on them); they open in another program. */
    static final long MAX_BYTES = 10L * 1024 * 1024;

    private final Window owner;
    private final VaultStore store;
    private final VaultEntry entry;
    private final Runnable onActive;
    private final Runnable onSaved;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "etvg-editor");
        t.setDaemon(true);
        return t;
    });
    private final TextArea area = new TextArea();
    private final Label status = new Label("Opening...");
    private final TextField find = new TextField();
    private final HBox findBar = new HBox(8);
    private Stage stage;
    private TextDocument document;
    private String savedText = "";
    private boolean loaded;
    private boolean saving;

    /**
     * @param onActive called on any use, so the idle timers know the person is here
     * @param onSaved  called after each successful save, so the list can refresh its size and date
     */
    public TextEditorWindow(Window owner, VaultStore store, VaultEntry entry, Runnable onActive, Runnable onSaved) {
        this.owner = owner;
        this.store = store;
        this.entry = entry;
        this.onActive = onActive;
        this.onSaved = onSaved;
    }

    public void show() {
        stage = new Stage();
        stage.initOwner(owner);
        stage.setTitle("Editing: " + entry.name());
        Icons.apply(stage);

        area.setStyle("-fx-font-family: monospace;");
        area.setDisable(true);
        VBox.setVgrow(area, Priority.ALWAYS);

        Button save = new Button("Save");
        save.setOnAction(e -> save(null));
        Button close = new Button("Close");
        close.setOnAction(e -> stage.fireEvent(new javafx.stage.WindowEvent(stage, javafx.stage.WindowEvent.WINDOW_CLOSE_REQUEST)));
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox buttons = new HBox(8, status, spacer, save, close);
        buttons.setAlignment(Pos.CENTER_LEFT);

        find.setPromptText("Find");
        Button next = new Button("Find Next");
        next.setOnAction(e -> findNext());
        find.setOnAction(e -> findNext());
        Button hide = new Button("Hide");
        hide.setOnAction(e -> toggleFind(false));
        findBar.getChildren().addAll(new Label("Find:"), find, next, hide);
        findBar.setAlignment(Pos.CENTER_LEFT);
        findBar.setVisible(false);
        findBar.setManaged(false);

        VBox root = new VBox(8, findBar, area, buttons);
        root.setPadding(new Insets(10));
        Scene scene = new Scene(root, 820, 600);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.S, KeyCombination.SHORTCUT_DOWN), () -> save(null));
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.F, KeyCombination.SHORTCUT_DOWN), () -> toggleFind(true));
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        stage.setScene(scene);
        stage.setOnCloseRequest(e -> {
            if (!canClose()) {
                e.consume();
            }
        });
        stage.setOnHidden(e -> worker.shutdown());
        area.textProperty().addListener((o, was, now) -> updateTitle());
        stage.show();
        load();
    }

    public Stage stage() {
        return stage;
    }

    private void load() {
        worker.submit(() -> {
            try {
                byte[] bytes = store.readBytes(entry.id(), MAX_BYTES);
                TextDocument doc = TextDocument.decode(bytes);
                Platform.runLater(() -> {
                    document = doc;
                    savedText = doc.text();
                    area.setText(doc.text());
                    area.setDisable(false);
                    area.positionCaret(0);
                    loaded = true;
                    status.setText("Ready");
                    updateTitle();
                    area.requestFocus();
                });
            } catch (TextDocument.NotTextException e) {
                Platform.runLater(() -> {
                    Alerts.info(stage, "Cannot Edit", e.getMessage() + "\nUse Open in System App instead.");
                    stage.close();
                });
            } catch (Exception e) {
                Platform.runLater(() -> {
                    Alerts.error(stage, "Cannot Open", Errors.message(e));
                    stage.close();
                });
            }
        });
    }

    private boolean dirty() {
        return loaded && !area.getText().equals(savedText);
    }

    private void updateTitle() {
        stage.setTitle((dirty() ? "* " : "") + "Editing: " + entry.name());
    }

    /**
     * Saves. When it finishes, {@code after} runs on the window thread (it is null for a plain Save).
     */
    private void save(Runnable after) {
        if (!loaded || saving) {
            return;
        }
        String text = area.getText();
        byte[] bytes = document.encode(text);
        saving = true;
        status.setText("Saving...");
        worker.submit(() -> {
            try {
                store.replaceContent(entry.id(), bytes);
                Platform.runLater(() -> {
                    saving = false;
                    savedText = text;
                    status.setText("Saved " + LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT)));
                    updateTitle();
                    onSaved.run();
                    if (after != null) {
                        after.run();
                    }
                });
            } catch (Exception e) {
                Platform.runLater(() -> {
                    saving = false;
                    status.setText("Not saved");
                    Alerts.error(stage, "Save Failed", Errors.message(e));
                });
            }
        });
    }

    /** @return true if the window may close now. Otherwise it asks, and closes by itself after a save. */
    private boolean canClose() {
        if (!dirty()) {
            return true;
        }
        javafx.scene.control.Alert alert = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.CONFIRMATION,
                "Save the changes to \"" + entry.name() + "\" before closing?", ButtonType.YES, ButtonType.NO, ButtonType.CANCEL);
        alert.initOwner(stage);
        alert.setTitle("Save Changes?");
        alert.setHeaderText(null);
        Alerts.style(alert);
        ButtonType choice = alert.showAndWait().orElse(ButtonType.CANCEL);
        if (choice == ButtonType.YES) {
            save(() -> stage.close());
            return false;
        }
        return choice == ButtonType.NO;
    }

    private void toggleFind(boolean show) {
        findBar.setVisible(show);
        findBar.setManaged(show);
        if (show) {
            String selected = area.getSelectedText();
            if (!selected.isEmpty() && !selected.contains("\n")) {
                find.setText(selected);
            }
            find.requestFocus();
            find.selectAll();
        } else {
            area.requestFocus();
        }
    }

    private void findNext() {
        String query = find.getText();
        if (query.isEmpty()) {
            return;
        }
        String text = area.getText().toLowerCase(Locale.ROOT);
        String needle = query.toLowerCase(Locale.ROOT);
        int from = Math.max(area.getSelection().getEnd(), area.getCaretPosition());
        int at = text.indexOf(needle, from);
        if (at < 0) {
            at = text.indexOf(needle); // wrap around
        }
        if (at < 0) {
            status.setText("Not found");
            return;
        }
        area.selectRange(at, at + needle.length());
        status.setText("Found");
    }
}
