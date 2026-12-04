package net.englandtechnologies.vaultApp.ui.admin;

import javafx.application.Platform;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.ApiModels.UserSummary;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Messages;

/**
 * Opens the access screen for one user (the "Manage Access" button in the user list): loads what
 * the user has, then shows the permission grid and the custom permission sets.
 */
public final class UserAccessLauncher {

    private UserAccessLauncher() {
    }

    public static void open(Window owner, Session session, AdminApi admin, UserSummary target, Runnable onActive) {
        admin.userAccess(session.token(), target.id()).whenComplete((access, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(owner, "Manage Access", Messages.forAccountError(error));
                return;
            }
            AccessDialog.forUser(owner, target.username() + " Permission Configuration", access.entries(), access.templates(),
                    (name, granted) -> admin.setUserAccess(session.token(), target.id(), granted),
                    sets -> admin.setUserTemplates(session.token(), target.id(), sets), onActive).show();
        }));
    }
}
