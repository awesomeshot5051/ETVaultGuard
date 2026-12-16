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
import net.englandtechnologies.vaultApp.ui.account.EmailSetupFlow;
import net.englandtechnologies.vaultApp.ui.account.RegisterDialog;
import net.englandtechnologies.vaultApp.ui.account.SecurityDialog;
import net.englandtechnologies.vaultApp.ui.admin.ChangeUsernameDialog;
import net.englandtechnologies.vaultApp.ui.admin.DeletionRequestFlow;
import net.englandtechnologies.vaultApp.ui.admin.GlobalAccessWindow;
import net.englandtechnologies.vaultApp.ui.admin.SwitchUserDialog;
import net.englandtechnologies.vaultApp.ui.admin.SystemPolicyDialog;
import net.englandtechnologies.vaultApp.ui.admin.UserAccessLauncher;
import net.englandtechnologies.vaultApp.ui.admin.UserListWindow;
import net.englandtechnologies.vaultApp.ui.dashboard.DashboardFactory;
import net.englandtechnologies.vaultApp.ui.dashboard.DashboardScreen;
import net.englandtechnologies.vaultApp.ui.vault.VaultWindow;

/**
 * Decides what is on screen. It owns the stage, switches between login and dashboard, and opens
 * the dialogs and windows. Screens never reach for the stage or each other: they get callbacks.
 */
public final class Navigator {

    private final Stage stage;
    private final AppServices services;
    private volatile PasswordPolicy policy = PasswordPolicy.defaults();
    private Stage vaultWindow;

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
        // Whatever ended the session (sign out, idle, expiry, revoked), the vault key must not outlive it.
        services.vault().lock();
        closeOtherWindows();
        LoginView view = new LoginView(services.login(), services.browser(), this::onLoggedIn, notice, isError);
        if (username != null) {
            view.prefillUsername(username);
        }
        stage.setScene(view.scene());
        view.focusFirstField();
        // Ask the server whether people may register; if it cannot be reached, the button simply is not offered.
        services.api().registrationInfo().whenComplete((info, error) -> {
            if (error != null) {
                return;
            }
            Platform.runLater(() -> {
                if (info.isOpen()) {
                    view.offerRegistration(() -> showRegister(info));
                }
                if (info.passkeyLogin()) {
                    view.offerPasskeyLogin();
                }
            });
        });
    }

    private void showRegister(ApiModels.RegistrationInfo info) {
        new RegisterDialog(stage, services.accounts(), info, (name, status) -> {
            showLogin(registeredNotice(status), false, name);
        }).showAndWait();
    }

    private static String registeredNotice(String status) {
        return "PENDING".equals(status)
                ? "Account created. An administrator must approve it before you can sign in."
                : "Account created. You can sign in now. After you sign in, confirm your email with the code we mailed you.";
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
        javafx.scene.Parent view = dashboard.getView(); // builds a new layout on every call: use this one for everything
        Scene scene = new Scene(view, 760, 690);
        Styles.apply(scene, "Styles.css", "dashboard.css", "app.css");
        scene.addEventFilter(InputEvent.ANY, e -> sessions().touch());
        // The dashboard is bigger than the login window: grow around the window's middle, not its corner.
        double centerX = stage.getX() + stage.getWidth() / 2;
        double centerY = stage.getY() + stage.getHeight() / 2;
        stage.setScene(scene);
        widenToFit(view);
        Platform.runLater(() -> keepCentered(centerX, centerY));
    }

    private void keepCentered(double centerX, double centerY) {
        javafx.geometry.Rectangle2D area = PrimaryScreen.get().getVisualBounds();
        double x = centerX - stage.getWidth() / 2;
        double y = centerY - stage.getHeight() / 2;
        stage.setX(Math.max(area.getMinX(), Math.min(x, area.getMaxX() - stage.getWidth())));
        stage.setY(Math.max(area.getMinY(), Math.min(y, area.getMaxY() - stage.getHeight())));
    }

    /** Widens the window, if needed, so the dashboard's content (such as the welcome message) is not cut off. */
    private void widenToFit(javafx.scene.Parent root) {
        root.applyCss();
        double needed = root.prefWidth(-1);
        double available = stage.getScene().getWidth();
        if (needed <= available) {
            return;
        }
        double extra = needed - available;
        javafx.geometry.Rectangle2D area = PrimaryScreen.get().getVisualBounds();
        double width = Math.min(stage.getWidth() + extra, area.getWidth());
        double x = stage.getX() - (width - stage.getWidth()) / 2;
        stage.setWidth(width);
        stage.setX(Math.max(area.getMinX(), Math.min(x, area.getMaxX() - width)));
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
        if (session.user().mfaSetupRequired()) {
            Platform.runLater(() -> requireSecuritySetup(session));
        } else if (session.user().mustChangePassword()) {
            // Let the dashboard appear first, then require the change.
            Platform.runLater(() -> showChangePassword(true));
        } else {
            Platform.runLater(() -> offerEmailConfirmation(session));
        }
    }

    /**
     * After signing in with an address that is not confirmed yet (for example a new self-registered account),
     * offers to confirm it now with the code the server mailed. "Later" leaves it for Security, and the question
     * comes back at the next sign-in until the address is confirmed.
     */
    private void offerEmailConfirmation(Session session) {
        services.security().status(session).whenComplete((status, error) -> Platform.runLater(() -> {
            if (error != null || status.email() == null || status.emailVerified() || !status.emailAvailable()
                    || sessions().current() == null) {
                return;
            }
            if (Alerts.confirm(stage, "Confirm Your Email", "Your email address is not confirmed yet.",
                    "Send a 6-digit code to " + status.email() + " and confirm it now?")) {
                new EmailSetupFlow(stage, session, services.security()).start(null, status.email(), new char[0], true);
            }
        }));
    }

    /**
     * An administrator requires a second factor and this account has none. The server refuses everything else until
     * it has one, so the Security window opens at once, and signing out is the only other way out.
     */
    private void requireSecuritySetup(Session session) {
        Alerts.info(stage, "Two-Step Verification Required", "Your administrator requires two-step verification for your "
                + "account. Set up an authenticator app or add a passkey now. Until you do, nothing else will work.");
        new SecurityDialog(stage, session, services.security(), services.browser(), sessions()::touch).showAndWait();
        services.security().status(session).whenComplete((status, error) -> Platform.runLater(() -> {
            if (error == null && status.hasSecondFactor()) {
                // The old session object still says "setup required"; a fresh sign-in is the clean way to clear it.
                if (session.user().mustChangePassword()) {
                    showChangePassword(true);
                }
                return;
            }
            logoutWithNotice("Two-step verification is required. Sign in again and set it up to continue.");
        }));
    }

    private void logoutWithNotice(String notice) {
        sessions().logout();
        showLogin(notice, true);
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
        if (!forced) {
            openChangePassword(session, false, null);
            return;
        }
        // The first sign-in of an account an administrator created: choosing the password also covers the email
        // address (added if missing, then confirmed with the mailed code). If the status cannot be read, the
        // password is still changed and the email can be done later under Security.
        services.security().status(session).whenComplete((status, error) -> Platform.runLater(() -> openChangePassword(
                session, true, error != null ? null : new ChangePasswordDialog.EmailPlan(status.email(),
                        status.email() != null && !status.emailVerified(), status.emailAvailable()))));
    }

    private void openChangePassword(Session session, boolean forced, ChangePasswordDialog.EmailPlan plan) {
        EmailSetupFlow flow = new EmailSetupFlow(stage, session, services.security());
        new ChangePasswordDialog(stage, session, services.passwords(), policy, forced,
                () -> {
                    sessions().markPasswordChanged();
                    showDashboard();
                },
                this::logout, sessions()::touch, plan, flow::start).showAndWait();
    }

    void showSecurity() {
        Session session = sessions().current();
        if (session == null) {
            return;
        }
        if (sessions().isSwitched()) {
            Alerts.info(stage, "Security", "Security settings belong to the real user and cannot be changed while you act as them.");
            return;
        }
        new SecurityDialog(stage, session, services.security(), services.browser(), sessions()::touch).showAndWait();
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
                .thenCombine(services.admin().getMfaPolicy(session.token()), (both, mfa) -> new Object[]{both[0], both[1], mfa})
                .whenComplete((both, error) -> Platform.runLater(() -> {
                    if (error != null) {
                        Alerts.error(stage, "System Configuration", Messages.forAccountError(error));
                        return;
                    }
                    new SystemPolicyDialog(stage, session, services.admin(), (net.englandtechnologies.passwords.PasswordPolicy) both[0],
                            (String) both[1], (ApiModels.MfaPolicy) both[2], saved -> policy = saved, sessions()::touch).showAndWait();
                }));
    }

    void showSwitchUser() {
        Session session = sessions().current();
        if (session != null) {
            new SwitchUserDialog(stage, session, services.admin(), services.switchUser(), switched -> {
                services.vault().lock();
                closeOtherWindows();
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

    /**
     * Opens the vault window. It is not offered to a switched-user session (the server refuses the key slots there
     * too), to an account that may not manage files, or before a forced password change is done.
     */
    void showVault() {
        Session session = sessions().current();
        if (session == null) {
            return;
        }
        if (sessions().isSwitched()) {
            Alerts.info(stage, "Vault", "The vault is not available while you are using Switch User. "
                    + "A vault belongs to its owner and opens only with their password.");
            return;
        }
        if (!session.allowedActions().contains("files.manage")) {
            Alerts.info(stage, "Vault", "You are not allowed to use the vault.");
            return;
        }
        if (session.user().mustChangePassword()) {
            Alerts.info(stage, "Vault", "Change your password first. The vault key is protected by your password, "
                    + "so it must be one only you know.");
            return;
        }
        if (vaultWindow != null && vaultWindow.isShowing()) {
            vaultWindow.toFront();
            return;
        }
        VaultWindow window = new VaultWindow(stage, session, services.vault(), new net.englandtechnologies.vaultApp.vault.SystemFileOpener(),
                sessions()::touch);
        window.show();
        vaultWindow = window.stage();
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
