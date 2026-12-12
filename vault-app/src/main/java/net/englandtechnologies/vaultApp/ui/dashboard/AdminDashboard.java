package net.englandtechnologies.vaultApp.ui.dashboard;

import javafx.scene.Parent;
import net.englandtechnologies.vaultApp.api.Session;

import java.util.List;

import static net.englandtechnologies.vaultApp.ui.dashboard.DashboardFeature.*;

/**
 * Dashboard for an administrator: everything a standard user has, plus user management, creating
 * users, logs and access control. System configuration, database management and switching users
 * are the SuperAdmin's alone.
 */
public final class AdminDashboard implements DashboardScreen {

    static final List<DashboardFeature> FEATURES = List.of(
            CHANGE_USERNAME, CHANGE_PASSWORD, SECURITY, MANAGE_USERS, CREATE_USER, VIEW_LOGS, MANAGE_FILES, VAULT,
            PASSWORD_MANAGER, SETTINGS, ACCESS_CONTROL, REQUEST_DELETION);

    private final Session session;
    private final DashboardActions actions;
    private final String switchedBy;

    /**
     * @param switchedBy the SuperAdmin's username while they act as this user, or null
     */
    public AdminDashboard(Session session, DashboardActions actions, String switchedBy) {
        this.session = session;
        this.actions = actions;
        this.switchedBy = switchedBy;
    }

    @Override
    public Parent getView() {
        return DashboardLayout.build(session, FEATURES, actions, switchedBy);
    }
}
