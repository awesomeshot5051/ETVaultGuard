package net.englandtechnologies.vaultApp.ui.dashboard;

import javafx.scene.Parent;
import net.englandtechnologies.vaultApp.api.Session;

import java.util.List;

import static net.englandtechnologies.vaultApp.ui.dashboard.DashboardFeature.*;

/**
 * Dashboard for the one SuperAdmin: everything an administrator has, plus database management
 * and access control.
 */
public final class SuperAdminDashboard implements DashboardScreen {

    static final List<DashboardFeature> FEATURES = List.of(
            CHANGE_USERNAME, CHANGE_PASSWORD, SECURITY, MANAGE_USERS, CREATE_USER, VIEW_LOGS, MANAGE_DATABASE,
            SYSTEM_CONFIGURATION, MANAGE_FILES, VAULT, SWITCH_USER, PASSWORD_MANAGER, SETTINGS, ACCESS_CONTROL);

    private final Session session;
    private final DashboardActions actions;
    private final String switchedBy;

    /**
     * @param switchedBy the SuperAdmin's username while they act as this user, or null
     */
    public SuperAdminDashboard(Session session, DashboardActions actions, String switchedBy) {
        this.session = session;
        this.actions = actions;
        this.switchedBy = switchedBy;
    }

    @Override
    public Parent getView() {
        return DashboardLayout.build(session, FEATURES, actions, switchedBy);
    }
}
