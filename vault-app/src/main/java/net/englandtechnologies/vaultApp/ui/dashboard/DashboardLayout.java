package net.englandtechnologies.vaultApp.ui.dashboard;

import javafx.geometry.HPos;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.VBox;
import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.api.Session;

import java.util.List;

/**
 * The look shared by every role's dashboard (same layout as the original project): a welcome
 * header, a scrollable two-column grid of buttons inside a panel, and a Logout button. The role
 * classes decide <em>which</em> features to offer; this class decides how they are laid out.
 */
final class DashboardLayout {

    private DashboardLayout() {
    }

    /**
     * @param features the features this role offers, in order
     * @param switchedBy the SuperAdmin's username while they act as this user, or null
     * @return the dashboard root. Features whose required action is not allowed are left out.
     */
    static Parent build(Session session, List<DashboardFeature> features, DashboardActions actions, String switchedBy) {
        VBox root = new VBox(15);
        root.setPadding(new Insets(20));
        root.setAlignment(Pos.CENTER);
        root.setFillWidth(true);
        root.getStyleClass().add("root");

        Label welcome = new Label("Welcome, " + session.user().displayName());
        welcome.getStyleClass().add("dashboard-header");
        Label banner = null;
        if (switchedBy != null) {
            banner = new Label("You are acting as " + session.user().username() + " (switched by " + switchedBy + ").");
            banner.getStyleClass().add("error-label");
        }

        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(10);
        grid.setPadding(new Insets(5));
        grid.setAlignment(Pos.CENTER);
        grid.getStyleClass().add("grid-pane");
        for (int i = 0; i < 2; i++) {
            ColumnConstraints column = new ColumnConstraints();
            column.setPercentWidth(50);
            column.setHalignment(HPos.CENTER);
            grid.getColumnConstraints().add(column);
        }

        int index = 0;
        for (DashboardFeature feature : features) {
            if (!isVisible(feature, session)) {
                continue;
            }
            Button button = new Button(feature.label());
            button.setMaxWidth(Double.MAX_VALUE);
            button.getStyleClass().add("button");
            button.setOnAction(e -> run(feature, actions));
            grid.add(button, index % 2, index / 2);
            GridPane.setFillWidth(button, Boolean.TRUE);
            index++;
        }

        VBox panel = new VBox(grid);
        panel.setPadding(new Insets(20));
        panel.getStyleClass().add("panel");

        ScrollPane scroll = new ScrollPane(panel);
        scroll.setFitToWidth(true);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        scroll.getStyleClass().add("scroll-pane");

        Button logout = new Button(switchedBy != null ? "Exit User Mode" : "Logout");
        logout.setMaxWidth(350);
        logout.getStyleClass().add("button");
        logout.setOnAction(e -> run(null, actions));

        root.getChildren().add(welcome);
        if (banner != null) {
            root.getChildren().add(banner);
        }
        root.getChildren().addAll(scroll, logout);
        return root;
    }

    private static boolean isVisible(DashboardFeature feature, Session session) {
        String required = feature.requiredAction();
        return required == null || session.allowedActions().contains(required);
    }

    /**
     * Runs a feature, or logs out when {@code feature} is null. A failure is logged and does not
     * take the dashboard down.
     */
    private static void run(DashboardFeature feature, DashboardActions actions) {
        try {
            if (feature == null) {
                actions.logout();
            } else {
                feature.run(actions);
            }
        } catch (RuntimeException e) {
            logger.getLogger().severe("Dashboard action failed: " + (feature == null ? "logout" : feature), e);
        }
    }
}
