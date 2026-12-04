package net.englandtechnologies.vaultApp.ui;

import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ChoiceDialog;
import javafx.scene.control.Dialog;
import javafx.scene.control.DialogPane;
import javafx.stage.Stage;
import javafx.stage.Window;

import java.net.URL;
import java.util.List;
import java.util.Optional;

/**
 * Message boxes in the application's style (ported from the original project's FXAlertStyler:
 * the Styles.css stylesheet and the form-container look, no header text).
 */
public final class Alerts {

    private Alerts() {
    }

    public static void info(Window owner, String title, String message) {
        show(Alert.AlertType.INFORMATION, owner, title, message);
    }

    public static void warning(Window owner, String title, String message) {
        show(Alert.AlertType.WARNING, owner, title, message);
    }

    public static void error(Window owner, String title, String message) {
        show(Alert.AlertType.ERROR, owner, title, message);
    }

    /**
     * Asks a yes/no question.
     *
     * @return true if the user chose Yes
     */
    public static boolean confirm(Window owner, String title, String header, String message) {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
        if (owner != null) {
            alert.initOwner(owner);
        }
        alert.setTitle(title);
        alert.setHeaderText(header);
        alert.setContentText(message);
        ButtonType yes = new ButtonType("Yes");
        ButtonType no = new ButtonType("No", javafx.scene.control.ButtonBar.ButtonData.CANCEL_CLOSE);
        alert.getButtonTypes().setAll(yes, no);
        style(alert);
        return alert.showAndWait().filter(b -> b == yes).isPresent();
    }

    /**
     * Asks the user to pick one of several values.
     *
     * @return the choice, or empty if cancelled
     */
    public static Optional<String> choose(Window owner, String title, String header, String label,
                                          List<String> options) {
        ChoiceDialog<String> dialog = new ChoiceDialog<>(options.getFirst(), options);
        if (owner != null) {
            dialog.initOwner(owner);
        }
        dialog.setTitle(title);
        dialog.setHeaderText(header);
        dialog.setContentText(label);
        style(dialog);
        return dialog.showAndWait();
    }

    /**
     * Gives a dialog the application's look and icon.
     */
    public static void style(Dialog<?> dialog) {
        DialogPane pane = dialog.getDialogPane();
        URL css = Alerts.class.getResource("/styles/Styles.css");
        if (css != null && !pane.getStylesheets().contains(css.toExternalForm())) {
            pane.getStylesheets().add(css.toExternalForm());
        }
        if (!pane.getStyleClass().contains("form-container")) {
            pane.getStyleClass().add("form-container");
        }
        dialog.setOnShown(e -> {
            if (pane.getScene() != null && pane.getScene().getWindow() instanceof Stage stage) {
                Icons.apply(stage);
            }
        });
    }

    private static void show(Alert.AlertType type, Window owner, String title, String message) {
        Alert alert = new Alert(type);
        if (owner != null) {
            alert.initOwner(owner);
        }
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        style(alert);
        alert.showAndWait();
    }
}
