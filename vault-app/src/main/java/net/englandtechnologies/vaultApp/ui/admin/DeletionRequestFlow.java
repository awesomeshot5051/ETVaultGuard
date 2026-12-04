package net.englandtechnologies.vaultApp.ui.admin;

import javafx.application.Platform;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.ApiModels.AdminContact;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Messages;

import java.util.ArrayList;
import java.util.List;

/**
 * Request Deletion: asks the user to confirm, lets them pick one admin or all admins, and sends
 * the request. The server delivers it as a message that each admin sees when they sign in (the
 * original left a message file on the same computer, which only worked on one machine).
 */
public final class DeletionRequestFlow {

    private static final String ALL = "All Admins";

    private DeletionRequestFlow() {
    }

    public static void start(Window owner, Session session, AdminApi admin) {
        if (!Alerts.confirm(owner, "Account Deletion", "Request deletion of your account?",
                "Would you like to request deletion from an admin?")) {
            return;
        }
        admin.admins(session.token()).whenComplete((admins, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(owner, "Account Deletion", Messages.forAccountError(error));
                return;
            }
            List<AdminContact> others = admins.stream().filter(a -> !a.id().equals(session.user().id())).toList();
            if (others.isEmpty()) {
                Alerts.error(owner, "Account Deletion", "There is no other admin to send the request to.");
                return;
            }
            List<String> names = new ArrayList<>();
            names.add(ALL);
            others.forEach(a -> names.add(a.username()));
            Alerts.choose(owner, "Select Admin", "Send deletion request to:", "Choose an admin:", names)
                    .ifPresent(selected -> send(owner, session, admin, others, selected));
        }));
    }

    private static void send(Window owner, Session session, AdminApi admin, List<AdminContact> others, String selected) {
        String adminId = ALL.equals(selected) ? null
                : others.stream().filter(a -> a.username().equals(selected)).map(AdminContact::id).findFirst().orElse(null);
        admin.requestDeletion(session.token(), adminId).whenComplete((v, error) -> Platform.runLater(() -> {
            if (error == null) {
                Alerts.info(owner, "Request Sent", "Your deletion request has been sent.");
            } else {
                Alerts.error(owner, "Account Deletion", Messages.forAccountError(error));
            }
        }));
    }
}
