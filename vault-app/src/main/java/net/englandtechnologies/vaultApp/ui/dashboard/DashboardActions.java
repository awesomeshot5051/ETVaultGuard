package net.englandtechnologies.vaultApp.ui.dashboard;

/**
 * Everything a dashboard button can do. The dashboards depend on this interface only, so the
 * way each feature is opened (a dialog, a new scene, a "not available yet" message) is decided
 * in one place by the implementation, not scattered through the dashboards.
 *
 * <p>Methods are called on the JavaFX thread. A failure inside one must not break the
 * dashboard, so implementations handle their own errors.</p>
 */
public interface DashboardActions {

    void changeUsername();

    void changePassword();

    void security();

    void manageUsers();

    void createUser();

    void viewLogs();

    void manageDatabase();

    void systemConfiguration();

    void manageFiles();

    void openVault();

    void switchUser();

    void passwordManager();

    void settings();

    void accessControl();

    void requestDeletion();

    void logout();
}
