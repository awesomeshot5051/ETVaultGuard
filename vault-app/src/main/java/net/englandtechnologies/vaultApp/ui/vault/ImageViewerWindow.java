package net.englandtechnologies.vaultApp.ui.vault;

import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.crypto.vault.VaultEntry;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Styles;
import net.englandtechnologies.vaultApp.vault.VaultStore;

import java.io.ByteArrayInputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Shows a picture from the vault. It is decrypted into memory only, so nothing is written to disk to look at it.
 */
public final class ImageViewerWindow {

    static final long MAX_BYTES = 50L * 1024 * 1024;

    private final Window owner;
    private final VaultStore store;
    private final VaultEntry entry;
    private final Runnable onActive;
    private final ImageView view = new ImageView();
    private final ScrollPane scroll = new ScrollPane(view);
    private final Label info = new Label("Opening...");
    private Stage stage;
    private double zoom = 1.0;
    private boolean fit = true;

    public ImageViewerWindow(Window owner, VaultStore store, VaultEntry entry, Runnable onActive) {
        this.owner = owner;
        this.store = store;
        this.entry = entry;
        this.onActive = onActive;
    }

    public void show() {
        stage = new Stage();
        stage.initOwner(owner);
        stage.setTitle("Viewing: " + entry.name());
        Icons.apply(stage);
        view.setPreserveRatio(true);
        view.setSmooth(true);
        scroll.setPannable(true);
        scroll.setFitToWidth(false);

        Button fitButton = new Button("Fit");
        fitButton.setOnAction(e -> {
            fit = true;
            apply();
        });
        Button actual = new Button("100%");
        actual.setOnAction(e -> {
            fit = false;
            zoom = 1.0;
            apply();
        });
        Button in = new Button("+");
        in.setOnAction(e -> {
            fit = false;
            zoom = Math.min(zoom * 1.25, 16);
            apply();
        });
        Button out = new Button("-");
        out.setOnAction(e -> {
            fit = false;
            zoom = Math.max(zoom / 1.25, 0.05);
            apply();
        });
        Button close = new Button("Close");
        close.setOnAction(e -> stage.close());
        HBox bar = new HBox(8, fitButton, actual, in, out, info, close);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.setPadding(new Insets(8));

        BorderPane root = new BorderPane(scroll);
        root.setTop(bar);
        Scene scene = new Scene(root, 900, 650);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> onActive.run());
        scroll.viewportBoundsProperty().addListener((o, was, now) -> {
            if (fit) {
                apply();
            }
        });
        stage.setScene(scene);
        stage.show();
        load();
    }

    private void load() {
        ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "etvg-viewer");
            t.setDaemon(true);
            return t;
        });
        worker.submit(() -> {
            try {
                byte[] bytes = store.readBytes(entry.id(), MAX_BYTES);
                Image image = new Image(new ByteArrayInputStream(bytes));
                Platform.runLater(() -> {
                    if (image.isError() || image.getWidth() <= 0) {
                        Alerts.info(stage, "Cannot View", "This is not a picture the program can show. Use Open in System App instead.");
                        stage.close();
                        return;
                    }
                    view.setImage(image);
                    info.setText((int) image.getWidth() + " x " + (int) image.getHeight());
                    apply();
                });
            } catch (Exception e) {
                Platform.runLater(() -> {
                    Alerts.error(stage, "Cannot Open", Errors.message(e));
                    stage.close();
                });
            } finally {
                worker.shutdown();
            }
        });
    }

    private void apply() {
        Image image = view.getImage();
        if (image == null) {
            return;
        }
        if (fit) {
            double w = Math.max(50, scroll.getViewportBounds().getWidth() - 4);
            double h = Math.max(50, scroll.getViewportBounds().getHeight() - 4);
            double scale = Math.min(1.0, Math.min(w / image.getWidth(), h / image.getHeight()));
            view.setFitWidth(image.getWidth() * scale);
            view.setFitHeight(image.getHeight() * scale);
        } else {
            view.setFitWidth(image.getWidth() * zoom);
            view.setFitHeight(image.getHeight() * zoom);
        }
    }
}
