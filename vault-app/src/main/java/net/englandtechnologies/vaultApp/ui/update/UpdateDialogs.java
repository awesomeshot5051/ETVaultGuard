package net.englandtechnologies.vaultApp.ui.update;

import javafx.application.Platform;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.TextArea;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.scene.text.Text;
import javafx.scene.text.TextFlow;
import javafx.stage.Stage;
import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.AppErrors;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Styles;
import net.englandtechnologies.vaultApp.update.ReleaseInfo;
import net.englandtechnologies.vaultApp.update.ReleaseNotes;
import net.englandtechnologies.vaultApp.update.UpdateDownloader;
import net.englandtechnologies.vaultApp.update.UpdateTarget;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Optional;

/**
 * The update windows: the offer, the changelog and the download with progress.
 *
 * <p>For an optional update the user can say Later. For a required one ("Update Required" in the release
 * header) the only choices are to install it or to exit the program: the window cannot be closed in any other way,
 * a failed download brings the offer back, and nothing else in the program can be used while it is open.</p>
 */
public final class UpdateDialogs {

    private final Stage owner;
    private final ReleaseInfo release;
    private final String currentVersion;
    private final UpdateDownloader downloader;
    private final UpdateTarget target;
    private final Runnable exitProgram;

    /**
     * @param exitProgram ends the program (used when a required update is declined, and after the installer starts)
     */
    public UpdateDialogs(Stage owner, ReleaseInfo release, String currentVersion, UpdateDownloader downloader,
                         UpdateTarget target, Runnable exitProgram) {
        this.owner = owner;
        this.release = release;
        this.currentVersion = currentVersion;
        this.downloader = downloader;
        this.target = target;
        this.exitProgram = exitProgram;
    }

    /**
     * Shows the offer. Call on the FX thread.
     */
    public void offer() {
        boolean required = release.required();
        String checksum = ReleaseNotes.checksumFor(release.notes(), target);

        Alert alert = new Alert(required ? Alert.AlertType.WARNING : Alert.AlertType.INFORMATION);
        alert.initOwner(owner);
        alert.setTitle(required ? "Critical Update Required" : "Update Available");
        alert.setHeaderText("Version " + release.version() + " is available!");

        String message = "You are currently running version " + currentVersion + ".";
        message += required
                ? "\n\nThis is a MANDATORY update.\nYou must install it to continue using ETVaultGuard."
                : "\n\nYou can keep working while the update downloads.";
        if (checksum == null) {
            message += "\n\nThis release does not publish a checksum, so the download cannot be verified.";
        }
        TextFlow content = new TextFlow(whiteText(message));
        if (release.important() != null) {
            content.getChildren().add(whiteText("\n\n"));
            content.getChildren().addAll(MarkdownText.render(release.important()));
        }
        alert.getDialogPane().setContent(content);
        alert.getDialogPane().setMinWidth(560);
        alert.getDialogPane().setMinHeight(250);
        Alerts.style(alert);

        ButtonType install = new ButtonType("Download & Install", ButtonBar.ButtonData.OK_DONE);
        ButtonType changelog = new ButtonType("Show Changelog", ButtonBar.ButtonData.LEFT);
        // Closing the window is the same as the last button: Exit for a required update, Later otherwise.
        ButtonType leave = new ButtonType(required ? "Exit ETVaultGuard" : "Later", ButtonBar.ButtonData.CANCEL_CLOSE);
        alert.getButtonTypes().setAll(install, changelog, leave);

        Optional<ButtonType> choice = alert.showAndWait();
        if (choice.isPresent() && choice.get() == install) {
            startDownload(checksum);
        } else if (choice.isPresent() && choice.get() == changelog) {
            showChangelog();
            offer();
        } else if (required) {
            exitProgram.run();
        }
    }

    private void showChangelog() {
        Stage stage = new Stage();
        stage.initOwner(owner);
        stage.setTitle("Changelog - Version " + release.version());
        stage.setMinWidth(600);
        stage.setMinHeight(400);
        Icons.apply(stage);

        Label title = new Label("Release Notes - Version " + release.version());
        title.getStyleClass().add("login-title");
        TextArea notes = new TextArea(release.notes().isBlank() ? "No release notes available." : release.notes());
        notes.setEditable(false);
        notes.setWrapText(true);
        notes.setPrefRowCount(20);
        Button close = new Button("Close");
        close.getStyleClass().add("button");
        close.setDefaultButton(true);
        close.setOnAction(e -> stage.close());
        HBox buttons = new HBox(close);
        buttons.setAlignment(Pos.CENTER_RIGHT);

        VBox layout = new VBox(10, title, notes, buttons);
        layout.setPadding(new Insets(20));
        layout.getStyleClass().add("root");
        Scene scene = new Scene(layout, 640, 480);
        Styles.apply(scene, "Styles.css", "app.css");
        stage.setScene(scene);
        stage.showAndWait();
    }

    private void startDownload(String checksum) {
        Stage progressWindow = new Stage();
        progressWindow.initOwner(owner);
        progressWindow.setTitle("Downloading Update");
        progressWindow.setResizable(false);
        progressWindow.setAlwaysOnTop(true);
        Icons.apply(progressWindow);

        ProgressBar bar = new ProgressBar(0);
        bar.setPrefWidth(400);
        Label status = new Label("Preparing download...");
        status.getStyleClass().add("info-label");
        VBox layout = new VBox(10, status, bar);
        layout.setAlignment(Pos.CENTER);
        layout.setPadding(new Insets(20));
        layout.setMinWidth(450);
        layout.getStyleClass().add("root");
        Scene scene = new Scene(layout);
        Styles.apply(scene, "Styles.css", "app.css");
        progressWindow.setScene(scene);

        Task<Path> task = new Task<>() {
            @Override
            protected Path call() throws Exception {
                updateMessage("Requesting a secure download...");
                updateProgress(-1, -1);
                return downloader.download(target, release.version(), checksum, fraction -> {
                    updateProgress(fraction, 1.0);
                    updateMessage(fraction < 0 ? "Downloading..." : String.format("Downloading... %.0f%%", fraction * 100));
                }, this::isCancelled);
            }
        };
        bar.progressProperty().bind(task.progressProperty());
        status.textProperty().bind(task.messageProperty());

        task.setOnSucceeded(e -> {
            progressWindow.close();
            launchInstaller(task.getValue());
        });
        task.setOnFailed(e -> {
            progressWindow.close();
            Throwable error = task.getException();
            logger.getLogger().warning("Update download failed: " + error.getMessage());
            Alerts.error(owner, "Update Failed", "Could not complete the update:\n" + error.getMessage());
            if (release.required()) {
                offer(); // a required update cannot be skipped by a failed download
            }
        });
        task.setOnCancelled(e -> progressWindow.close());

        progressWindow.setOnCloseRequest(e -> {
            if (!task.isRunning()) {
                return;
            }
            boolean required = release.required();
            boolean confirmed = Alerts.confirm(progressWindow, "Cancel Download?", null, required
                    ? "A download is in progress.\nIf you cancel, the program will exit.\nDo you want to cancel?"
                    : "A download is in progress. Are you sure you want to cancel?");
            if (confirmed) {
                task.cancel();
                if (required) {
                    exitProgram.run();
                }
            } else {
                e.consume();
            }
        });

        progressWindow.show();
        Thread thread = new Thread(task, "etvg-update-download");
        thread.setDaemon(true);
        thread.start();
    }

    private void launchInstaller(Path installer) {
        try {
            if (!installer.toFile().setExecutable(true, false)) {
                logger.getLogger().warning("Could not mark the installer executable: " + installer);
            }
            ProcessBuilder pb = switch (target) {
                case MACOS -> new ProcessBuilder("open", installer.toString());
                case LINUX -> new ProcessBuilder("xdg-open", installer.toString());
                case WINDOWS -> new ProcessBuilder(installer.toString());
            };
            pb.start();
            logger.getLogger().info("Update installer started: " + installer);
            exitProgram.run();
        } catch (IOException e) {
            AppErrors.logError(e);
            Alerts.error(owner, "Update Error", "The update was downloaded but could not be started:\n" + installer);
            if (release.required()) {
                offer();
            }
        }
    }

    private static Text whiteText(String content) {
        Text t = new Text(content);
        t.setStyle("-fx-font-size: 14px;");
        t.setFill(javafx.scene.paint.Color.WHITE);
        return t;
    }

    /**
     * Runs the whole check: asks for the latest release and, if it is newer, shows the offer. Does nothing
     * (and says nothing) if the check fails.
     */
    public static void checkAndOffer(Stage owner, net.englandtechnologies.vaultApp.update.UpdateChecker checker,
                                     String currentVersion, UpdateDownloader downloader, Runnable exitProgram) {
        checker.check().thenAccept(found -> found.ifPresent(release -> Platform.runLater(() ->
                new UpdateDialogs(owner, release, currentVersion, downloader, UpdateTarget.current(), exitProgram).offer())));
    }
}
