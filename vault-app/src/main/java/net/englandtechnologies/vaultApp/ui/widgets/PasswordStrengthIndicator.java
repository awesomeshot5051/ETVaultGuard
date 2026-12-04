package net.englandtechnologies.vaultApp.ui.widgets;

import javafx.scene.control.Label;
import javafx.scene.control.TextInputControl;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import net.englandtechnologies.passwords.PasswordStrength;
import net.englandtechnologies.passwords.StrengthLevel;

import java.util.Objects;

/**
 * Coloured bar and label showing the estimated strength of the password being typed. Ported from
 * the original project; the entropy logic lives in vault-core ({@link PasswordStrength}) and the
 * colours come from PMS.css.
 */
public final class PasswordStrengthIndicator extends VBox {

    private static final String GREY = "-fx-background-color: grey; -fx-background-radius: 5;";

    private final Region strengthBar;
    private final Label strengthLabel;

    public PasswordStrengthIndicator() {
        setSpacing(5);
        strengthBar = new Region();
        strengthBar.setPrefSize(200, 8);
        strengthBar.setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        strengthBar.setMaxSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        strengthBar.setStyle(GREY);

        strengthLabel = new Label("Enter password...");
        strengthLabel.getStyleClass().add("status-label");
        strengthLabel.setStyle("-fx-font-size: 11px;");
        getChildren().addAll(strengthBar, strengthLabel);

        var css = PasswordStrengthIndicator.class.getResource("/styles/PMS.css");
        if (css != null) {
            getStylesheets().add(Objects.requireNonNull(css).toExternalForm());
        }
    }

    /**
     * Updates the meter whenever one of the (visible) fields changes.
     */
    public void bindToFields(TextInputControl... controls) {
        for (TextInputControl control : controls) {
            control.textProperty().addListener((_, _, newVal) -> {
                if (control.isVisible()) {
                    updateStrength(newVal);
                }
            });
        }
    }

    private void updateStrength(String password) {
        if (password == null || password.isEmpty()) {
            strengthBar.getStyleClass().clear();
            strengthBar.setStyle(GREY);
            strengthLabel.setText("Enter password...");
            return;
        }
        int entropy = PasswordStrength.calculateRealEntropy(password);
        StrengthLevel level = PasswordStrength.getLevel(entropy);

        strengthBar.getStyleClass().removeAll("strength-weak", "strength-moderate", "strength-strong",
                "strength-robust", "strength-unbreakable");
        strengthBar.setStyle("-fx-background-radius: 5;");

        String styleClass = switch (level) {
            case WEAK -> "strength-weak";
            case MODERATE -> "strength-moderate";
            case STRONG -> "strength-strong";
            case ROBUST -> "strength-robust";
            case UNBREAKABLE -> "strength-unbreakable";
            default -> "";
        };
        if (styleClass.isEmpty()) {
            strengthBar.setStyle(GREY);
        } else {
            strengthBar.getStyleClass().add(styleClass);
        }
        strengthLabel.setText(level + " (" + entropy + " bits)");
    }
}
