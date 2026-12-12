package net.englandtechnologies.vaultApp.ui.dashboard;

import javafx.scene.Parent;
import net.englandtechnologies.vaultApp.api.Session;

import java.util.List;

import static net.englandtechnologies.vaultApp.ui.dashboard.DashboardFeature.*;

/**
 * Dashboard for a standard user: own account, own files, vault, password manager, settings.
 */
public final class StandardDashboard implements DashboardScreen {

    static final List<DashboardFeature> FEATURES = List.of(
            CHANGE_USERNAME, CHANGE_PASSWORD, SECURITY, MANAGE_FILES, VAULT, PASSWORD_MANAGER, SETTINGS, REQUEST_DELETION);

    private final Session session;
    private final DashboardActions actions;
    private final String switchedBy;

    /**
     * @param switchedBy the SuperAdmin's username while they act as this user, or null
     */
    public StandardDashboard(Session session, DashboardActions actions, String switchedBy) {
        this.session = session;
        this.actions = actions;
        this.switchedBy = switchedBy;
    }

    @Override
    public Parent getView() {
        return DashboardLayout.build(session, FEATURES, actions, switchedBy);
    }
}
