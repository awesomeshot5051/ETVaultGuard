package net.englandtechnologies.vaultApp.ui.vault;

import javafx.application.Platform;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.TextArea;
import javafx.stage.DirectoryChooser;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import net.englandtechnologies.crypto.vault.VaultEntry;
import net.englandtechnologies.utilities.Detectors.FileTypeDetector;
import net.englandtechnologies.utilities.FileUtilities.FileType;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.vault.PathNames;
import net.englandtechnologies.vaultApp.vault.StoreException;
import net.englandtechnologies.vaultApp.vault.TextDocument;
import net.englandtechnologies.vaultApp.vault.VaultStore;
import net.englandtechnologies.vaultApp.vault.stego.Steganography;

import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.ExecutorService;

/**
 * Hidden data (steganography) for a text or a picture in the vault: edit a message hidden in it, hide a file in a
 * picture, or take a hidden file out. The result is saved back into the same vault file.
 *
 * <p>The dialog says what this is and is not: it hides, the vault protects. A hidden message is readable by anyone who
 * knows to look once the file leaves the vault.</p>
 */
final class HiddenDataDialog {

    private static final long MAX_BYTES = 50L * 1024 * 1024;

    private final Window owner;
    private final VaultStore store;
    private final VaultEntry entry;
    private final ExecutorService worker;
    private final Runnable onChanged;

    HiddenDataDialog(Window owner, VaultStore store, VaultEntry entry, ExecutorService worker, Runnable onChanged) {
        this.owner = owner;
        this.store = store;
        this.entry = entry;
        this.worker = worker;
        this.onChanged = onChanged;
    }

    static boolean applies(VaultEntry e) {
        if (e.isFolder()) {
            return false;
        }
        FileType type = FileTypeDetector.detect(e.name());
        return type == FileType.TEXT || type == FileType.IMAGE;
    }

    void show() {
        boolean image = FileTypeDetector.detect(entry.name()) == FileType.IMAGE;
        worker.submit(() -> {
            try {
                byte[] bytes = store.readBytes(entry.id(), image ? MAX_BYTES : TextEditorWindow.MAX_BYTES);
                if (image) {
                    BufferedImage picture = Steganography.readImage(bytes);
                    Optional<Steganography.Hidden> hidden = Steganography.reveal(picture);
                    Platform.runLater(() -> imageChoices(picture, hidden));
                } else {
                    TextDocument doc = TextDocument.decode(bytes);
                    Optional<String> hidden = Steganography.revealFromText(doc.text());
                    Platform.runLater(() -> textEditor(doc, hidden.orElse("")));
                }
            } catch (TextDocument.NotTextException e) {
                Platform.runLater(() -> Alerts.info(owner, "Hidden Data", e.getMessage()));
            } catch (Exception e) {
                Platform.runLater(() -> Alerts.error(owner, "Hidden Data", Errors.message(e)));
            }
        });
    }

    // ------------------------------------------------------------------ texts

    private void textEditor(TextDocument doc, String current) {
        Optional<String> message = editMessage("Hidden Message in \"" + entry.name() + "\"",
                "A message can be hidden inside this text with invisible characters. The text looks the same. "
                        + "Leave the box empty and press Save to remove a hidden message.", current);
        message.ifPresent(m -> save(doc.encode(Steganography.hideInText(doc.text(), m)), null, m.isEmpty() ? "removed" : "saved"));
    }

    // ------------------------------------------------------------------ pictures

    private void imageChoices(BufferedImage picture, Optional<Steganography.Hidden> hidden) {
        ButtonType text = new ButtonType("Hidden Message...");
        ButtonType hide = new ButtonType("Hide a File...");
        ButtonType extract = new ButtonType("Extract Hidden File...");
        ButtonType cancel = new ButtonType("Close", ButtonBar.ButtonData.CANCEL_CLOSE);
        Alert alert = new Alert(Alert.AlertType.NONE);
        alert.initOwner(owner);
        alert.setTitle("Hidden Data");
        alert.setHeaderText("Hidden data in \"" + entry.name() + "\"");
        long room = Steganography.capacityBytes(picture);
        String now = hidden.map(h -> h.isFile() ? "It hides a file named \"" + h.fileName() + "\" (" + Format.size(h.data().length) + ")."
                : "It hides a message.").orElse("Nothing is hidden in it yet.");
        alert.setContentText(now + "\nThis picture can hide up to " + Format.size(room) + ". It holds one thing at a time: "
                + "hiding something new replaces what was there.\n\nThis hides data, it does not protect it. The vault keeps the picture "
                + "encrypted, but once it is decrypted and shared, anyone who knows to look can read what is hidden.");
        alert.getButtonTypes().setAll(text, hide);
        if (hidden.map(Steganography.Hidden::isFile).orElse(false)) {
            alert.getButtonTypes().add(extract);
        }
        alert.getButtonTypes().add(cancel);
        Alerts.style(alert);
        Optional<ButtonType> choice = alert.showAndWait();
        if (choice.isEmpty() || choice.get() == cancel) {
            return;
        }
        if (choice.get() == text) {
            String current = hidden.filter(h -> !h.isFile()).map(Steganography.Hidden::text).orElse("");
            editMessage("Hidden Message in \"" + entry.name() + "\"",
                    "The message is hidden in the picture's pixels. It holds up to " + Format.size(room) + ". "
                            + "Leave it empty and press Save to remove it. A hidden file, if there is one, is replaced.", current)
                    .ifPresent(m -> {
                        try {
                            savePicture(m.isEmpty() ? picture : Steganography.hideText(picture, m));
                        } catch (IllegalArgumentException e) {
                            Alerts.error(owner, "Hidden Data", e.getMessage());
                        } catch (IOException e) {
                            Alerts.error(owner, "Hidden Data", Errors.message(e));
                        }
                    });
        } else if (choice.get() == hide) {
            hideFile(picture, room);
        } else {
            extractFile(hidden.orElseThrow());
        }
    }

    private void hideFile(BufferedImage picture, long room) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Choose a file to hide in " + entry.name());
        File chosen = chooser.showOpenDialog(owner);
        if (chosen == null) {
            return;
        }
        try {
            long size = Files.size(chosen.toPath());
            if (size > room) {
                Alerts.error(owner, "Hidden Data", "That file is " + Format.size(size) + " and this picture can only hide "
                        + Format.size(room) + ". Use a larger picture.");
                return;
            }
            BufferedImage result = Steganography.hideFile(picture, chosen.getName(), Files.readAllBytes(chosen.toPath()));
            savePicture(result);
        } catch (IllegalArgumentException e) {
            Alerts.error(owner, "Hidden Data", e.getMessage());
        } catch (IOException e) {
            Alerts.error(owner, "Hidden Data", Errors.message(e));
        }
    }

    private void extractFile(Steganography.Hidden hidden) {
        DirectoryChooser chooser = new DirectoryChooser();
        chooser.setTitle("Save the hidden file \"" + hidden.fileName() + "\" to which folder?");
        File folder = chooser.showDialog(owner);
        if (folder == null) {
            return;
        }
        try {
            Path target = PathNames.uniqueTarget(folder.toPath().resolve(PathNames.cleanName(hidden.fileName())));
            Files.write(target, hidden.data());
            Alerts.info(owner, "Hidden Data", "Saved as " + target + "\n\nIt is a plain file now, outside the vault.");
        } catch (IOException | RuntimeException e) {
            Alerts.error(owner, "Hidden Data", Errors.message(e));
        }
    }

    /**
     * Saves a picture with hidden data. Pixels must stay exact, so it is written as PNG. A picture that is not a PNG
     * (a JPEG, say) becomes one, with the file's name changed to match, after asking.
     */
    private void savePicture(BufferedImage picture) throws IOException {
        byte[] png = Steganography.toPng(picture);
        String name = entry.name();
        boolean isPng = name.toLowerCase(java.util.Locale.ROOT).endsWith(".png");
        String newName = null;
        if (!isPng) {
            int dot = name.lastIndexOf('.');
            newName = (dot > 0 ? name.substring(0, dot) : name) + ".png";
            if (!Alerts.confirm(owner, "Save as PNG", "This picture will be saved as a PNG and renamed to \"" + newName + "\"",
                    "Hidden data only survives in a lossless format. A picture in another format (such as JPEG) is converted, "
                            + "which can make the file larger.\n\nContinue?")) {
                return;
            }
        }
        save(png, newName, "saved");
    }

    // ------------------------------------------------------------------ shared

    private Optional<String> editMessage(String title, String header, String initial) {
        javafx.scene.control.Dialog<String> dialog = new javafx.scene.control.Dialog<>();
        dialog.initOwner(owner);
        dialog.setTitle(title);
        dialog.setHeaderText(header);
        TextArea area = new TextArea(initial);
        area.setWrapText(true);
        area.setPrefRowCount(10);
        dialog.getDialogPane().setContent(area);
        ButtonType save = new ButtonType("Save", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(save, ButtonType.CANCEL);
        dialog.setResultConverter(b -> b == save ? area.getText() : null);
        Alerts.style(dialog);
        return dialog.showAndWait();
    }

    /**
     * Writes new content (and, for a picture that changed format, a new name) into the vault file.
     */
    private void save(byte[] content, String newName, String what) {
        worker.submit(() -> {
            try {
                store.replaceContent(entry.id(), content);
                if (newName != null) {
                    renameWithFallback(newName);
                }
                Platform.runLater(() -> {
                    onChanged.run();
                    Alerts.info(owner, "Hidden Data", "The hidden data was " + what + ".");
                });
            } catch (Exception e) {
                Platform.runLater(() -> Alerts.error(owner, "Hidden Data", Errors.message(e)));
            }
        });
    }

    private void renameWithFallback(String wanted) throws IOException {
        String name = wanted;
        for (int i = 1; i < 100; i++) {
            try {
                store.rename(entry.id(), name);
                return;
            } catch (StoreException e) {
                if (e.kind() != StoreException.Kind.NAME_TAKEN) {
                    throw e;
                }
                int dot = wanted.lastIndexOf('.');
                name = wanted.substring(0, dot) + " (" + i + ")" + wanted.substring(dot);
            }
        }
    }
}
