package net.englandtechnologies.vaultApp.ui;

import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.input.InputEvent;
import javafx.stage.Stage;
import javafx.stage.Window;
import net.englandtechnologies.passwords.PasswordPolicy;
import net.englandtechnologies.vaultApp.api.ApiModels;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.ApiModels.UserSummary;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.api.SessionManager;
import net.englandtechnologies.vaultApp.files.ManageFiles;
import net.englandtechnologies.vaultApp.logs.LogViewer;
import net.englandtechnologies.vaultApp.ui.account.ChangePasswordDialog;
import net.englandtechnologies.vaultApp.ui.account.CreateUserDialog;
import net.englandtechnologies.vaultApp.ui.account.RegisterDialog;
import net.englandtechnologies.vaultApp.ui.admin.ChangeUsernameDialog;
import net.englandtechnologies.vaultApp.ui.admin.DeletionRequestFlow;
import net.englandtechnologies.vaultApp.ui.admin.GlobalAccessWindow;
import net.englandtechnologies.vaultApp.ui.admin.SwitchUserDialog;
import net.englandtechnologies.vaultApp.ui.admin.SystemPolicyDialog;
import net.englandtechnologies.vaultApp.ui.admin.UserAccessLauncher;
import net.englandtechnologies.vaultApp.ui.admin.UserListWindow;
import net.englandtechnologies.vaultApp.ui.dashboard.DashboardFactory;
import net.englandtechnologies.vaultApp.ui.dashboard.DashboardScreen;

/**
 * Decides what is on screen. It owns the stage, switches between login and dashboard, and opens
 * the dialogs and windows. Screens never reach for the stage or each other: they get callbacks.
 */
public final class Navigator {

    private final Stage stage;
    private final AppServices services;
    private volatile PasswordPolicy policy = PasswordPolicy.defaults();

    public Navigator(Stage stage, AppServices services) {
        this.stage = stage;
        this.services = services;
        Icons.apply(stage);
    }

    // ---------------------------------------------------------------- top-level screens

    public void showLogin(String notice, boolean isError) {
        showLogin(notice, isError, null);
    }

    /**
     * @param username a username to put in the field (after registering), or null
     */
    public void showLogin(String notice, boolean isError, String username) {
        closeOtherWindows();
        LoginView view = new LoginView(services.login(), this::onLoggedIn, notice, isError);
        if (username != null) {
            view.prefillUsername(username);
        }
        stage.setScene(view.scene());
        view.focusFirstField();
        // Ask the server whether people may register; if it cannot be reached, the button simply is not offered.
        services.api().registrationInfo().whenComplete((info, error) -> {
            if (error == null && info.isOpen()) {
                Platform.runLater(() -> view.offerRegistration(() -> showRegister(info)));
            }
        });
    }

    private void showRegister(ApiModels.RegistrationInfo info) {
        new RegisterDialog(stage, services.accounts(), info, (name, status) -> {
            String text = "PENDING".equals(status)
                    ? "Account created. An administrator must approve it before you can sign in."
                    : "Account created. You can sign in now.";
            showLogin(text, false, name);
        }).showAndWait();
    }

    /**
     * Shows the dashboard for the session in effect, or the login screen if there is none.
     */
    public void showDashboard() {
        Session session = sessions().current();
        if (session == null) {
            showLogin(null, false);
            return;
        }
        String switchedBy = sessions().isSwitched() ? sessions().original().user().username() : null;
        DashboardScreen dashboard = DashboardFactory.create(session, new NavigatorActions(this), switchedBy);
        Scene scene = new Scene(dashboard.getView(), 760, 690);
        Styles.apply(scene, "Styles.css", "dashboard.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> sessions().touch());
        stage.setScene(scene);
    }

    /**
     * Called when a session ends without the user asking for it.
     */
    public void onSessionEnded(SessionManager.EndReason reason) {
        if (reason == SessionManager.EndReason.SWITCH_ENDED) {
            closeOtherWindows();
            showDashboard();
            Alerts.info(stage, "Switch User", "The switched session ended. You are back in your own session.");
            return;
        }
        showLogin(switch (reason) {
            case IDLE -> "You were signed out because of inactivity.";
            case EXPIRED -> "Your session expired. Please sign in again.";
            case REVOKED -> "Your session was ended by the server. Please sign in again.";
            case CONNECTION_LOST -> "You were signed out because the server could not be reached.";
            case SWITCH_ENDED -> "";
        }, true);
    }

    private void onLoggedIn(Session session) {
        sessions().start(session);
        refreshPolicy();
        showDashboard();
        checkMessages();
        if (session.user().mustChangePassword()) {
            // Let the dashboard appear first, then require the change.
            Platform.runLater(() -> showChangePassword(true));
        }
    }

    // ---------------------------------------------------------------- features (called by NavigatorActions)

    void showCreateUser() {
        Session session = sessions().current();
        if (session != null) {
            new CreateUserDialog(stage, session, services.accounts(), policy, sessions()::touch).showAndWait();
        }
    }

    void showChangePassword(boolean forced) {
        Session session = sessions().current();
        if (session == null) {
            return;
        }
        new ChangePasswordDialog(stage, session, services.passwords(), policy, forced,
                () -> {
                    sessions().markPasswordChanged();
                    showDashboard();
                },
                this::logout, sessions()::touch).showAndWait();
    }

    void showChangeUsername() {
        Session session = sessions().current();
        if (session != null) {
            new ChangeUsernameDialog(stage, session, services.admin(), sessions()::markUsernameChanged,
                    sessions()::touch).showAndWait();
        }
    }

    void showManageUsers() {
        Session session = sessions().current();
        if (session != null) {
            new UserListWindow(stage, session, services.admin(), this::showUserAccess, this::requestDeletion,
                    sessions()::touch).show();
        }
    }

    private void showUserAccess(UserSummary target) {
        Session session = sessions().current();
        if (session != null) {
            UserAccessLauncher.open(stage, session, services.admin(), target, sessions()::touch);
        }
    }

    void showAccessControl() {
        Session session = sessions().current();
        if (session != null) {
            new GlobalAccessWindow(stage, session, services.admin(), sessions()::touch).show();
        }
    }

    void showSystemConfiguration() {
        Session session = sessions().current();
        if (session == null) {
            return;
        }
        services.admin().getPolicy(session.token())
                .thenCombine(services.api().registrationInfo(), (current, registration) -> new Object[]{current, registration.mode()})
                .whenComplete((both, error) -> Platform.runLater(() -> {
                    if (error != null) {
                        Alerts.error(stage, "System Configuration", Messages.forAccountError(error));
                        return;
                    }
                    new SystemPolicyDialog(stage, session, services.admin(), (net.englandtechnologies.passwords.PasswordPolicy) both[0],
                            (String) both[1], saved -> policy = saved, sessions()::touch).showAndWait();
                }));
    }

    void showSwitchUser() {
        Session session = sessions().current();
        if (session != null) {
            new SwitchUserDialog(stage, session, services.admin(), services.switchUser(), switched -> {
                sessions().startSwitched(switched);
                refreshPolicy();
                showDashboard();
            }, sessions()::touch).showAndWait();
        }
    }

    void showLogs() {
        Session session = sessions().current();
        if (session != null) {
            new LogViewer(stage, session.user().role() == Role.SUPERADMIN && !sessions().isSwitched())
                    .showLogSelectionDialog();
        }
    }

    void showFileManager() {
        ManageFiles.launchFolderScanner(stage);
    }

    void showDatabaseRemoved() {
        // The original already showed exactly this message: the feature was removed for security
        // reasons. The API has no way to run arbitrary SQL, by design.
        Alerts.error(stage, "Manage Database",
                "This feature has been removed for security reasons\nReplacement coming in a future update");
    }

    void requestDeletion() {
        Session session = sessions().current();
        if (session != null) {
            DeletionRequestFlow.start(stage, session, services.admin());
        }
    }

    void notAvailable(String feature) {
        Alerts.info(stage, feature, feature + " is not available yet.");
    }

    /**
     * Ends the switched session and returns to the SuperAdmin's own, or signs out.
     */
    void logout() {
        if (sessions().isSwitched()) {
            sessions().exitSwitched();
            closeOtherWindows();
            refreshPolicy();
            showDashboard();
            return;
        }
        sessions().logout();
        showLogin(null, false);
    }

    // ---------------------------------------------------------------- helpers

    private SessionManager sessions() {
        return services.sessions();
    }

    /**
     * Loads the password policy from the server. Until it arrives (or if the server cannot be
     * reached) the built-in length rules apply.
     */
    private void refreshPolicy() {
        Session session = sessions().current();
        if (session == null) {
            return;
        }
        services.admin().getPolicy(session.token()).whenComplete((loaded, error) -> {
            if (error == null) {
                policy = loaded;
            }
        });
    }

    /**
     * Shows messages left for this user, for example "X has requested their account be deleted".
     */
    private void checkMessages() {
        Session session = sessions().current();
        if (session == null) {
            return;
        }
        services.admin().takeMessages(session.token()).whenComplete((messages, error) -> {
            if (error == null && !messages.isEmpty()) {
                Platform.runLater(() -> messages.forEach(m ->
                        Alerts.info(stage, "Message for You", "You have an unread message:\n\n" + m.body())));
            }
        });
    }

    private void closeOtherWindows() {
        for (Window window : new java.util.ArrayList<>(Window.getWindows())) {
            if (window instanceof Stage other && other != stage) {
                other.close();
            }
        }
    }
}
