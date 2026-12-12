package net.englandtechnologies.vaultApp.ui.dashboard;

import java.util.function.Consumer;

/**
 * Every button the dashboards can show, in display order, with the server action that governs it.
 *
 * <p>{@code requiredAction} is an action name from the server's policy tables (the same names as
 * the {@code allowedActions} hint in the login response). A button is shown only if the user's
 * allowed actions contain it. That is a convenience: the server decides on every real request.
 * {@code null} means no policy action exists for the feature yet, so the role alone decides.
 * (The original project's Code Cracker and Number Game are not part of this application.)</p>
 *
 * <p>Manage Database, System Configuration and Switch User are offered on the SuperAdmin dashboard
 * only, and the server also checks that the caller is the SuperAdmin.</p>
 */
public enum DashboardFeature {

    CHANGE_USERNAME("Change Username", "account.change_username", DashboardActions::changeUsername),
    CHANGE_PASSWORD("Change Password", "account.change_password", DashboardActions::changePassword),
    SECURITY("Security", null, DashboardActions::security),
    MANAGE_USERS("Manage Users", "users.manage", DashboardActions::manageUsers),
    CREATE_USER("Create User", "users.create", DashboardActions::createUser),
    VIEW_LOGS("View Logs", "logs.view", DashboardActions::viewLogs),
    MANAGE_DATABASE("Manage Database", null, DashboardActions::manageDatabase),
    SYSTEM_CONFIGURATION("System Configuration", "system.configure", DashboardActions::systemConfiguration),
    MANAGE_FILES("Manage Files and Folders", "files.manage", DashboardActions::manageFiles),
    VAULT("Vault", null, DashboardActions::openVault),
    SWITCH_USER("Switch User", null, DashboardActions::switchUser),
    PASSWORD_MANAGER("Password Manager", "password_manager.use", DashboardActions::passwordManager),
    SETTINGS("Settings", "settings.use", DashboardActions::settings),
    ACCESS_CONTROL("Access Control", "access.manage", DashboardActions::accessControl),
    REQUEST_DELETION("Request Deletion", null, DashboardActions::requestDeletion);

    private final String label;
    private final String requiredAction;
    private final Consumer<DashboardActions> handler;

    DashboardFeature(String label, String requiredAction, Consumer<DashboardActions> handler) {
        this.label = label;
        this.requiredAction = requiredAction;
        this.handler = handler;
    }

    public String label() {
        return label;
    }

    /**
     * @return the policy action that must be allowed, or null if none governs this feature yet
     */
    public String requiredAction() {
        return requiredAction;
    }

    public void run(DashboardActions actions) {
        handler.accept(actions);
    }
}
