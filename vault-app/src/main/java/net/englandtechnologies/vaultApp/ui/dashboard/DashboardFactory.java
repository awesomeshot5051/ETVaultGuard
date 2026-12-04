package net.englandtechnologies.vaultApp.ui.dashboard;

import net.englandtechnologies.vaultApp.api.Session;

/**
 * Picks the dashboard for the signed-in user's role. The role is a hint from the server; an
 * unknown or missing role gets the most restricted dashboard.
 */
public final class DashboardFactory {

    private DashboardFactory() {
    }

    /**
     * @param switchedBy the SuperAdmin's username while they act as this user, or null
     */
    public static DashboardScreen create(Session session, DashboardActions actions, String switchedBy) {
        return switch (session.user().role()) {
            case SUPERADMIN -> new SuperAdminDashboard(session, actions, switchedBy);
            case ADMIN -> new AdminDashboard(session, actions, switchedBy);
            case USER -> new StandardDashboard(session, actions, switchedBy);
        };
    }
}
