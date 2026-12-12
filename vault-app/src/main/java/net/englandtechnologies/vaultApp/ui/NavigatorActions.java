package net.englandtechnologies.vaultApp.ui;

import net.englandtechnologies.vaultApp.ui.dashboard.DashboardActions;

/**
 * Connects the dashboard buttons to what the application can do. To wire a feature up later,
 * change its one method here. Vault, Password Manager and Settings are not rebuilt yet and show a
 * "not available yet" message.
 */
final class NavigatorActions implements DashboardActions {

    private final Navigator navigator;

    NavigatorActions(Navigator navigator) {
        this.navigator = navigator;
    }

    @Override
    public void changeUsername() {
        navigator.showChangeUsername();
    }

    @Override
    public void changePassword() {
        navigator.showChangePassword(false);
    }

    @Override
    public void security() {
        navigator.showSecurity();
    }

    @Override
    public void manageUsers() {
        navigator.showManageUsers();
    }

    @Override
    public void createUser() {
        navigator.showCreateUser();
    }

    @Override
    public void viewLogs() {
        navigator.showLogs();
    }

    @Override
    public void manageDatabase() {
        navigator.showDatabaseRemoved();
    }

    @Override
    public void systemConfiguration() {
        navigator.showSystemConfiguration();
    }

    @Override
    public void manageFiles() {
        navigator.showFileManager();
    }

    @Override
    public void switchUser() {
        navigator.showSwitchUser();
    }

    @Override
    public void accessControl() {
        navigator.showAccessControl();
    }

    @Override
    public void requestDeletion() {
        navigator.requestDeletion();
    }

    @Override
    public void logout() {
        navigator.logout();
    }

    // Not rebuilt yet.

    @Override
    public void openVault() {
        navigator.notAvailable("Vault");
    }

    @Override
    public void passwordManager() {
        navigator.notAvailable("Password Manager");
    }

    @Override
    public void settings() {
        navigator.notAvailable("Settings");
    }
}
