package net.englandtechnologies.vaultApp.ui.dashboard;

import javafx.scene.Parent;

/**
 * A dashboard: the screen shown after login. One implementation per role
 * ({@link StandardDashboard}, {@link AdminDashboard}, {@link SuperAdminDashboard}), chosen by
 * {@link DashboardFactory}. A dashboard knows nothing about stages, scenes, the network or the
 * session machinery: it shows buttons and calls {@link DashboardActions}.
 */
public interface DashboardScreen {

    /**
     * @return the complete dashboard UI
     */
    Parent getView();
}
