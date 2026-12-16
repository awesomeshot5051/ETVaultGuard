package net.englandtechnologies.vaultApp.ui.vault;

import javafx.animation.Animation;
import javafx.animation.KeyFrame;
import javafx.animation.PauseTransition;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.input.InputEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.Stage;
import javafx.stage.Window;
import javafx.util.Duration;
import net.englandtechnologies.crypto.vault.VaultEntry;
import net.englandtechnologies.crypto.vault.VaultException;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.vaultApp.ui.Messages;
import net.englandtechnologies.vaultApp.ui.PasswordPrompt;
import net.englandtechnologies.vaultApp.ui.Styles;
import net.englandtechnologies.vaultApp.vault.EditSessions;
import net.englandtechnologies.vaultApp.vault.FileOpener;
import net.englandtechnologies.vaultApp.vault.StoreException;
import net.englandtechnologies.vaultApp.vault.VaultService;
import net.englandtechnologies.vaultApp.vault.VaultStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * The vault window. It sets the vault up the first time, asks for the password to unlock it, and then shows the
 * {@link Explorer}: encrypted files and folders kept on this computer, browsable like any folder, with the real names
 * decrypted only here.
 *
 * <p>The password is only ever typed into {@link PasswordPrompt} and handed to {@link VaultService}, which wipes it.
 * Locking is done in one order, always: files open in other programs get a final save, the store is closed, and only
 * then is the vault key wiped. That is a hook on {@link VaultService#lock()}, so it is the same whether the person pressed
 * Lock, closed the window, signed out, was idle, or the session ended.</p>
 *
 * <p>It locks after five minutes without activity, but not while a file is being encrypted or decrypted, and while a
 * file is open in another program the application session is kept alive instead (the person is working, only not in
 * this window).</p>
 */
public final class VaultWindow {

    private static final Logger log = LoggerFactory.getLogger(VaultWindow.class);
    private static final Duration IDLE_LOCK = Duration.minutes(5);

    private final Window owner;
    private final Session session;
    private final VaultService vault;
    private final FileOpener opener;
    private final Runnable onActive;
    private final String userIdText;
    private final ExecutorService worker = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "etvg-vault-work");
        t.setDaemon(true);
        return t;
    });

    private final Label state = new Label("Locked");
    private final Label folderLabel = new Label();
    private final Label notice = new Label();
    private final Button unlockButton = new Button("Unlock");
    private final Button lockButton = new Button("Lock");
    private final Button changeFolder = new Button("Change Folder...");
    private final Button recoveryButton = new Button("Recovery Key...");
    private final StackPane content = new StackPane();
    private final Label lockedMessage = new Label("The vault is locked.");
    private final PauseTransition idleTimer = new PauseTransition(IDLE_LOCK);
    private final Timeline keepAlive = new Timeline(new KeyFrame(Duration.seconds(60), e -> keepSessionAlive()));

    private Stage stage;
    private VaultStore store;
    private EditSessions sessions;
    private Explorer explorer;
    private Runnable removeLockHook;
    private boolean busyOpening;

    public VaultWindow(Window owner, Session session, VaultService vault, FileOpener opener, Runnable onActive) {
        this.owner = owner;
        this.session = session;
        this.vault = vault;
        this.opener = opener;
        this.onActive = onActive;
        this.userIdText = session.user().id();
        keepAlive.setCycleCount(Animation.INDEFINITE);
    }

    /**
     * @return the window's stage once shown, so the caller can bring it to the front
     */
    public Stage stage() {
        return stage;
    }

    // ------------------------------------------------------------------ window

    public void show() {
        stage = new Stage();
        stage.initOwner(owner);
        stage.setTitle("Vault");
        Icons.apply(stage);

        Label title = new Label("Vault");
        title.getStyleClass().add("title-label");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox top = new HBox(10, title, spacer, state, unlockButton, lockButton, recoveryButton, changeFolder);
        top.setAlignment(Pos.CENTER_LEFT);
        folderLabel.setWrapText(true);
        notice.setWrapText(true);
        notice.setStyle("-fx-text-fill: #c0392b;");
        VBox header = new VBox(4, top, folderLabel, notice);
        header.setPadding(new Insets(10, 12, 6, 12));

        content.getChildren().add(lockedMessage);
        BorderPane root = new BorderPane(content);
        root.setTop(header);
        Scene scene = new Scene(root, 1000, 640);
        Styles.apply(scene, "Styles.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> {
            onActive.run();
            idleTimer.playFromStart();
        });
        stage.setScene(scene);

        unlockButton.setOnAction(e -> unlockFlow());
        lockButton.setOnAction(e -> lockNow());
        recoveryButton.setOnAction(e -> makeRecoveryKeyFlow());
        recoveryButton.setVisible(false);
        recoveryButton.setManaged(false);
        changeFolder.setOnAction(e -> changeFolderFlow());
        boolean mayMove = session.allowedActions().contains("vault_location.manage");
        changeFolder.setDisable(!mayMove);
        if (!mayMove) {
            changeFolder.setTooltip(new Tooltip("You are not allowed to change where the vault is stored."));
        }

        idleTimer.setOnFinished(e -> {
            if (explorer != null && explorer.isBusy() || busyOpening) {
                idleTimer.playFromStart(); // never lock in the middle of a file operation
            } else if (store != null && sessions != null && sessions.any()) {
                idleTimer.playFromStart(); // the person is working in another program
            } else if (store != null) {
                lockNow();
                Alerts.info(stage, "Vault", "The vault was locked after five minutes without activity.");
            }
        });
        stage.setOnHidden(e -> {
            idleTimer.stop();
            keepAlive.stop();
            vault.lock();
            worker.shutdown();
        });

        renderLocked();
        folderLabel.setText("Files are kept in: " + vault.folderFor(session));
        stage.show();
        idleTimer.playFromStart();
        begin();
    }

    /** While files are open in other programs the application session must not time out underneath them. */
    private void keepSessionAlive() {
        if (sessions != null && sessions.any()) {
            onActive.run();
        }
    }

    // ------------------------------------------------------------------ opening, setting up, unlocking

    private void begin() {
        setBusy(true);
        vault.status(session).whenComplete((status, error) -> Platform.runLater(() -> {
            setBusy(false);
            if (error != null) {
                Alerts.error(stage, "Vault", Messages.forAccountError(error));
                stage.close();
            } else if (!status.hasVault()) {
                setUpFlow();
            } else if (status.unlocked()) {
                afterUnlock();
            } else {
                unlockFlow();
            }
        }));
    }

    private void setUpFlow() {
        boolean go = Alerts.confirm(stage, "Set Up Your Vault", "Encrypt files on this computer",
                "Files you add are encrypted here with a key that only your password can open. They stay on this computer "
                        + "(in the folder shown), and the server never receives them.\n\n"
                        + "If you forget your password, the files cannot be recovered. Nobody can reset it for you.\n\n"
                        + "Set up the vault now?");
        if (!go) {
            stage.close();
            return;
        }
        Optional<char[]> password = PasswordPrompt.ask(stage, "Set up your vault.");
        if (password.isEmpty()) {
            stage.close();
            return;
        }
        setBusy(true);
        vault.setUp(session, password.get()).whenComplete((v, error) -> Platform.runLater(() -> {
            setBusy(false);
            if (error != null) {
                Alerts.error(stage, "Set Up Vault", Messages.forAccountError(error));
                renderLocked();
                return;
            }
            afterUnlock();
        }));
    }

    private void unlockFlow() {
        if (store != null) {
            return;
        }
        Optional<UnlockPrompt.Choice> choice = UnlockPrompt.ask(stage, "Unlock your vault.");
        if (choice.isEmpty()) {
            renderLocked();
            return;
        }
        if (choice.get().useRecoveryKey()) {
            recoveryUnlockFlow();
            return;
        }
        setBusy(true);
        vault.unlock(session, choice.get().password()).whenComplete((v, error) -> Platform.runLater(() -> {
            setBusy(false);
            if (error == null) {
                afterUnlock();
                return;
            }
            renderLocked();
            Throwable cause = Messages.unwrap(error);
            if (cause instanceof VaultException ve && ve.kind() == VaultException.Kind.AUTHENTICATION_FAILED) {
                Alerts.error(stage, "Unlock Vault", "That password did not open the vault. If you have forgotten it, use \"Unlock\" and then "
                        + "\"Use Recovery Key...\".");
            } else if (cause instanceof VaultException ve && ve.kind() == VaultException.Kind.UNSUPPORTED) {
                Alerts.error(stage, "Unlock Vault", "This vault needs a newer version of the program. Update ETVaultGuard and try again.");
            } else if (cause instanceof VaultService.TooManyAttemptsException slow) {
                Alerts.error(stage, "Unlock Vault", "Too many wrong passwords. Wait " + slow.waitSeconds() + " seconds and try again.");
            } else if (cause instanceof VaultService.NoVaultException) {
                setUpFlow();
            } else if (cause instanceof VaultService.StaleVaultDataException stale) {
                staleDataFlow(stale);
            } else {
                Alerts.error(stage, "Unlock Vault", Messages.forAccountError(error));
            }
        }));
    }

    /**
     * Opens the vault with the recovery key, for a person who has forgotten the password. This opens the vault only; the account's
     * password is not changed (that needs the old one).
     */
    private void recoveryUnlockFlow() {
        javafx.scene.control.TextInputDialog dialog = new javafx.scene.control.TextInputDialog();
        dialog.initOwner(stage);
        dialog.setTitle("Recovery Key");
        dialog.setHeaderText("Enter your recovery key");
        dialog.setContentText("Recovery key:");
        Alerts.style(dialog);
        Optional<String> text = dialog.showAndWait().map(String::trim).filter(t -> !t.isEmpty());
        if (text.isEmpty()) {
            renderLocked();
            return;
        }
        setBusy(true);
        vault.unlockWithRecoveryKey(session, text.get()).whenComplete((v, error) -> Platform.runLater(() -> {
            setBusy(false);
            if (error == null) {
                offerPasswordRepair();
                return;
            }
            renderLocked();
            Throwable cause = Messages.unwrap(error);
            if (cause instanceof VaultException ve && ve.kind() == VaultException.Kind.MALFORMED) {
                Alerts.error(stage, "Recovery Key", ve.getMessage());
            } else if (cause instanceof VaultException ve && ve.kind() == VaultException.Kind.AUTHENTICATION_FAILED) {
                Alerts.error(stage, "Recovery Key", "That recovery key did not open the vault. It may be an older key that was replaced by a newer one.");
            } else if (cause instanceof VaultException ve && ve.kind() == VaultException.Kind.UNSUPPORTED) {
                Alerts.error(stage, "Recovery Key", "This vault has no recovery key, or needs a newer version of the program.");
            } else if (cause instanceof VaultService.TooManyAttemptsException slow) {
                Alerts.error(stage, "Recovery Key", "Too many wrong keys. Wait " + slow.waitSeconds() + " seconds and try again.");
            } else if (cause instanceof VaultService.NoVaultException) {
                setUpFlow();
            } else if (cause instanceof VaultService.StaleVaultDataException stale) {
                staleDataFlow(stale);
            } else {
                Alerts.error(stage, "Recovery Key", Messages.forAccountError(error));
            }
        }));
    }

    /**
     * After the vault was opened with the recovery key: offers to make the account's current password open it again, so the key is not
     * needed next time. Declining, or any failure, leaves everything as it was; the vault is open for this session either way.
     */
    private void offerPasswordRepair() {
        boolean go = Alerts.confirm(stage, "Vault Password", "Make your current password open the vault again?",
                "The vault was opened with the recovery key. If you forgot the vault password, or your account password was reset, your "
                        + "current password may not open it. You can fix that now. The same vault key is kept, so no file changes and the "
                        + "recovery key keeps working. A copy of the old key slots is saved first.\n\n"
                        + "You need your current account password.\n\nFix it now?");
        if (!go) {
            afterUnlock();
            return;
        }
        Optional<char[]> password = PasswordPrompt.ask(stage, "Make this password open the vault.");
        if (password.isEmpty()) {
            afterUnlock();
            return;
        }
        setBusy(true);
        vault.repairPasswordSlot(session, password.get()).whenComplete((changed, error) -> Platform.runLater(() -> {
            setBusy(false);
            if (error != null) {
                Throwable cause = Messages.unwrap(error);
                if (cause instanceof net.englandtechnologies.vaultApp.api.ApiException api
                        && api.kind() == net.englandtechnologies.vaultApp.api.ApiException.Kind.INVALID_CREDENTIALS) {
                    Alerts.error(stage, "Vault Password", "That password was not accepted. Nothing was changed.");
                } else if (cause instanceof net.englandtechnologies.vaultApp.api.SlotBackupFailedException) {
                    Alerts.error(stage, "Vault Password", "A copy of the old key slots could not be saved, so nothing was changed.");
                } else {
                    Alerts.error(stage, "Vault Password", Messages.forAccountError(error));
                }
            } else if (changed) {
                Alerts.info(stage, "Vault Password", "Done. Your current password opens the vault again.");
            } else {
                Alerts.info(stage, "Vault Password", "Your current password already opens the vault. Nothing was changed.");
            }
            afterUnlock();
        }));
    }

    /** Makes a recovery key for the open vault, after the password is typed again, and shows it once. */
    private void makeRecoveryKeyFlow() {
        if (store == null) {
            return;
        }
        vault.hasRecoveryKey(session).whenComplete((has, checkError) -> Platform.runLater(() -> {
            boolean replaces = checkError == null && Boolean.TRUE.equals(has);
            boolean go = Alerts.confirm(stage, "Recovery Key", replaces ? "Make a new recovery key?" : "Make a recovery key?",
                    "A recovery key opens your vault if you forget your password. It is shown once and nobody, including the server, can "
                            + "show it again. You will be asked to type part of it back to prove you have a copy.\n\n"
                            + (replaces ? "Your current recovery key will stop working.\n\n" : "")
                            + "Continue?");
            if (!go) {
                return;
            }
            Optional<char[]> password = PasswordPrompt.ask(stage, "Make a recovery key.");
            if (password.isEmpty()) {
                return;
            }
            setBusy(true);
            vault.createRecoveryKey(session, password.get()).whenComplete((text, error) -> Platform.runLater(() -> {
                setBusy(false);
                if (error != null) {
                    Throwable cause = Messages.unwrap(error);
                    if (cause instanceof net.englandtechnologies.vaultApp.api.ApiException api
                            && api.kind() == net.englandtechnologies.vaultApp.api.ApiException.Kind.INVALID_CREDENTIALS) {
                        Alerts.error(stage, "Recovery Key", "That password was not accepted.");
                    } else {
                        Alerts.error(stage, "Recovery Key", Messages.forAccountError(error));
                    }
                    return;
                }
                RecoveryKeyDialog.showAndWait(stage, text);
            }));
        }));
    }

    /**
     * The server returned older (or differently changed) vault key data than this computer has seen. The vault was not
     * opened. The usual honest cause is a server restored from a backup, so the person can forget the saved copy.
     */
    private void staleDataFlow(VaultService.StaleVaultDataException stale) {
        boolean older = stale.reason() == VaultService.StaleVaultDataException.Reason.OLDER_THAN_SEEN;
        boolean forget = Alerts.confirm(stage, "Vault Key Data Does Not Match",
                older ? "The server returned older vault key data than this computer has already seen"
                        : "The server returned different vault key data under the same version number",
                (older ? "This computer has seen version " + stale.seenRevision() + ", and the server now says " + stale.offeredRevision() + ". "
                        : "Both are version " + stale.seenRevision() + ", but the contents differ. ")
                        + "This happens if the server was restored from a backup. It can also mean someone is feeding the "
                        + "program old data. The vault was not opened, and your files were not touched.\n\n"
                        + "If you know the server was restored, you can forget the copy saved on this computer and try again. "
                        + "Only that small copy is removed; none of your files are.\n\nForget the saved copy and try again?");
        if (forget) {
            vault.forgetSavedCopy(session);
            unlockFlow();
        }
    }

    /** The key is open. Open the folder index and show the explorer. */
    private void afterUnlock() {
        VaultService.Unlocked open = vault.unlockedFor(userIdText);
        if (open == null) {
            renderLocked();
            return;
        }
        Path folder = vault.folderFor(session);
        busyOpening = true;
        setBusy(true);
        worker.submit(() -> {
            try {
                VaultStore opened = openStore(open, folder);
                if (opened == null) {
                    Platform.runLater(() -> {
                        busyOpening = false;
                        setBusy(false);
                        lockNow();
                    });
                    return;
                }
                Platform.runLater(() -> showExplorer(opened, open, folder));
            } catch (StoreException e) {
                Platform.runLater(() -> {
                    busyOpening = false;
                    setBusy(false);
                    Alerts.error(stage, "Vault", e.getMessage());
                    lockNow();
                });
            } catch (IOException | RuntimeException e) {
                Platform.runLater(() -> {
                    busyOpening = false;
                    setBusy(false);
                    Alerts.error(stage, "Vault", Errors.message(e));
                    lockNow();
                });
            }
        });
    }

    /**
     * Opens the store. If the folder index is damaged, asks whether to rebuild it from the files that are there.
     *
     * @return the store, or null if the person declined
     */
    private VaultStore openStore(VaultService.Unlocked open, Path folder) throws IOException {
        try {
            return VaultStore.open(open.userId(), open.key(), open.keyVersion(), folder);
        } catch (StoreException e) {
            if (e.kind() != StoreException.Kind.INDEX_DAMAGED) {
                throw e;
            }
            boolean rebuild = askOnFxThread(() -> Alerts.confirm(stage, "Vault Folder Index Damaged",
                    "The list of folders and names in your vault cannot be read",
                    "Your encrypted files are still there. The program can rebuild the list from them. Every file comes back, "
                            + "but under a folder named \"" + VaultStore.RECOVERED + "\" with the name and folder it had when it was "
                            + "added, so renames and moves since then are lost. The damaged index is kept aside, not deleted.\n\n"
                            + "Rebuild it now?"));
            return rebuild ? VaultStore.openRebuilding(open.userId(), open.key(), open.keyVersion(), folder) : null;
        }
    }

    private <T> T askOnFxThread(java.util.function.Supplier<T> question) {
        java.util.concurrent.CompletableFuture<T> answer = new java.util.concurrent.CompletableFuture<>();
        Platform.runLater(() -> answer.complete(question.get()));
        return answer.join();
    }

    private void showExplorer(VaultStore opened, VaultService.Unlocked open, Path folder) {
        store = opened;
        sessions = new EditSessions(opened, open.userId(), vault.scratchDir(), opener, new EditSessions.Events() {
            @Override
            public void saved(EditSessions.Session s, VaultEntry updated) {
                refreshExplorer();
            }

            @Override
            public void problem(EditSessions.Session s, String message) {
                Platform.runLater(() -> notice.setText(message));
            }

            @Override
            public void changed() {
                refreshExplorer();
            }
        });
        explorer = new Explorer(stage, opened, sessions, worker, () -> {
            onActive.run();
            idleTimer.playFromStart();
        }, vault.scratchDir(), folder);
        content.getChildren().setAll(explorer.view());
        // Save open edits and close the store before the key is wiped, however the lock comes about.
        removeLockHook = vault.onBeforeLock(this::closeEditingAndStore);
        keepAlive.play();
        busyOpening = false;
        setBusy(false);
        renderUnlocked();
        offerUnsavedEdits();
    }

    private void refreshExplorer() {
        Explorer current = explorer;
        if (current != null) {
            current.sessionsChanged();
        }
    }

    /**
     * An earlier run may have left decrypted copies whose changes never reached the vault (a crash, a power cut, a
     * save that failed when the vault locked). Offer to save them now.
     */
    private void offerUnsavedEdits() {
        EditSessions current = sessions;
        if (current == null) {
            return;
        }
        List<Path> leftovers = current.leftovers(vault.scratchDir());
        if (leftovers.isEmpty()) {
            return;
        }
        ButtonType save = new ButtonType("Save Into the Vault");
        ButtonType discard = new ButtonType("Delete Them");
        ButtonType later = new ButtonType("Decide Later", ButtonBar.ButtonData.CANCEL_CLOSE);
        Alert alert = new Alert(Alert.AlertType.NONE);
        alert.initOwner(stage);
        alert.setTitle("Unsaved Edits Found");
        alert.setHeaderText("Edits that never reached the vault were found");
        alert.setContentText("Last time, " + leftovers.size() + (leftovers.size() == 1 ? " file was" : " files were")
                + " being edited in another program when the vault closed unexpectedly, so the changes may not have been saved. "
                + "Saving puts them in a folder named \"" + VaultStore.RECOVERED + " / " + EditSessions.UNSAVED_FOLDER
                + "\" in your vault, as separate files, and removes the temporary copies. Deleting removes them for good.");
        alert.getButtonTypes().setAll(save, discard, later);
        Alerts.style(alert);
        ButtonType choice = alert.showAndWait().orElse(later);
        if (choice == save) {
            worker.submit(() -> {
                try {
                    int saved = current.importLeftovers(vault.scratchDir());
                    Platform.runLater(() -> {
                        refreshExplorer();
                        Alerts.info(stage, "Unsaved Edits", saved + (saved == 1 ? " file was" : " files were") + " saved into \""
                                + VaultStore.RECOVERED + " / " + EditSessions.UNSAVED_FOLDER + "\".");
                    });
                } catch (Exception e) {
                    Platform.runLater(() -> Alerts.error(stage, "Unsaved Edits", Errors.message(e)));
                }
            });
        } else if (choice == discard) {
            worker.submit(() -> current.discardLeftovers(vault.scratchDir()));
        }
    }

    // ------------------------------------------------------------------ locking

    /**
     * Runs before the key is wiped: files open in other programs get a final save, then the store (which holds the
     * lock on the vault folder) is closed. Files that could not be saved keep their copy and are offered back at the
     * next unlock.
     */
    private void closeEditingAndStore() {
        EditSessions s = sessions;
        VaultStore st = store;
        Runnable remove = removeLockHook;
        sessions = null;
        store = null;
        explorer = null;
        removeLockHook = null;
        keepAlive.stop();
        List<String> failed = List.of();
        if (s != null) {
            try {
                failed = s.closeAll();
            } catch (RuntimeException e) {
                log.warn("Closing the files open in other programs failed: {}", e.toString());
            } finally {
                s.close();
            }
        }
        if (st != null) {
            st.close();
        }
        if (remove != null) {
            remove.run();
        }
        List<String> problems = failed;
        Platform.runLater(() -> {
            renderLocked();
            if (!problems.isEmpty()) {
                Alerts.warning(stage, "Unsaved Edits Kept", "These files could not be saved into the vault when it locked:\n\n"
                        + String.join("\n", problems) + "\n\nTheir temporary copies were kept so nothing is lost. "
                        + "Unlock the vault again and you will be offered to save them.");
            }
        });
    }

    private void lockNow() {
        if (explorer != null && explorer.isBusy()) {
            Alerts.info(stage, "Vault", "Wait for the current operation to finish, or press Cancel, before locking.");
            return;
        }
        vault.lock();
        renderLocked();
    }

    private void changeFolderFlow() {
        DirectoryChooser chooser = new DirectoryChooser();
        chooser.setTitle("Where should the vault keep its files?");
        File chosen = chooser.showDialog(stage);
        if (chosen == null) {
            return;
        }
        if (explorer != null && explorer.isBusy()) {
            Alerts.info(stage, "Vault", "Wait for the current operation to finish first.");
            return;
        }
        // The store belongs to the old folder, so the vault locks, switches, and asks for the password again.
        vault.lock();
        try {
            vault.chooseFolder(session, chosen.toPath());
        } catch (IOException e) {
            Alerts.error(stage, "Vault", "That folder could not be saved.");
            renderLocked();
            return;
        }
        folderLabel.setText("Files are kept in: " + vault.folderFor(session));
        Alerts.info(stage, "Vault Folder", "New files go to the folder you chose. Files already in the vault stay in the old "
                + "folder; move that folder's contents (the \"data\" folder and \"index.etvi\") there yourself if you want them in the new one.");
        renderLocked();
        unlockFlow();
    }

    // ------------------------------------------------------------------ small helpers

    private void renderLocked() {
        state.setText("Locked");
        unlockButton.setVisible(true);
        unlockButton.setManaged(true);
        lockButton.setVisible(false);
        lockButton.setManaged(false);
        recoveryButton.setVisible(false);
        recoveryButton.setManaged(false);
        notice.setText("");
        content.getChildren().setAll(lockedMessage);
    }

    private void renderUnlocked() {
        state.setText("Unlocked");
        unlockButton.setVisible(false);
        unlockButton.setManaged(false);
        lockButton.setVisible(true);
        lockButton.setManaged(true);
        recoveryButton.setVisible(true);
        recoveryButton.setManaged(true);
        folderLabel.setText("Files are kept in: " + vault.folderFor(session));
    }

    private void setBusy(boolean busy) {
        unlockButton.setDisable(busy);
        lockButton.setDisable(busy);
        recoveryButton.setDisable(busy);
        changeFolder.setDisable(busy || !session.allowedActions().contains("vault_location.manage"));
        if (busy && store == null) {
            lockedMessage.setText("Working...");
        } else if (store == null) {
            lockedMessage.setText("The vault is locked.");
        }
    }
}
