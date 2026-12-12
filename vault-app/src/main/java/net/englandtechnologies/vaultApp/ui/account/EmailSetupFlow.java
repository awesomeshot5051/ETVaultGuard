package net.englandtechnologies.vaultApp.ui.account;

import javafx.application.Platform;
import javafx.scene.control.TextInputDialog;
import javafx.stage.Window;
import net.englandtechnologies.vaultApp.api.ApiException;
import net.englandtechnologies.vaultApp.api.SecurityService;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.Messages;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * The email step that follows choosing a password for an account an administrator created: save the address
 * (if the account has none), have the server mail a six digit code, and type it back to prove the address exists.
 *
 * <p>Must be started when no other window of the program is in the middle of its own event loop (the Change
 * Password window has closed), because it opens windows of its own.</p>
 */
public final class EmailSetupFlow {

    private static final String AGAIN = "Try again";
    private static final String NEW_CODE = "Send a new code";
    private static final String LATER = "Later (under Security)";

    private final Window owner;
    private final Session session;
    private final SecurityService security;

    public EmailSetupFlow(Window owner, Session session, SecurityService security) {
        this.owner = owner;
        this.session = session;
        this.security = security;
    }

    /**
     * @param emailToSave the address to save first, or null if the account already has one
     * @param password    the password just chosen (needed to save an address); wiped by this method
     * @param mailAvailable whether the server can mail the code; if not, the address is only saved
     */
    public void start(String emailToSave, String existingEmail, char[] password, boolean mailAvailable) {
        CompletableFuture<Void> first;
        if (emailToSave != null) {
            first = security.changeEmail(session, password, emailToSave); // the server mails the code itself
        } else {
            java.util.Arrays.fill(password, '\0');
            first = mailAvailable ? security.sendEmailCode(session) : CompletableFuture.completedFuture(null);
        }
        String address = emailToSave != null ? emailToSave : existingEmail;
        first.whenComplete((v, error) -> Platform.runLater(() -> {
            if (error != null) {
                Alerts.error(owner, "Email Address", Messages.forAccountError(error)
                        + "\nYou can add and confirm your email later under Security.");
                return;
            }
            if (!mailAvailable) {
                Alerts.info(owner, "Email Address", "Your email address was saved.");
                return;
            }
            promptForCode(address);
        }));
    }

    private void promptForCode(String address) {
        while (true) {
            TextInputDialog input = new TextInputDialog();
            input.initOwner(owner);
            input.setTitle("Confirm Your Email");
            input.setHeaderText(null);
            input.setContentText("We sent a 6-digit code to " + address + ".\nType it here:");
            Alerts.style(input);
            Optional<String> typed = input.showAndWait().map(String::trim).filter(s -> !s.isEmpty());
            if (typed.isPresent()) {
                try {
                    security.verifyEmail(session, typed.get()).join();
                    Alerts.info(owner, "Confirm Your Email", "Your email address is confirmed.");
                    return;
                } catch (CompletionException e) {
                    if (!(e.getCause() instanceof ApiException api) || api.kind() != ApiException.Kind.BAD_REQUEST) {
                        Alerts.error(owner, "Confirm Your Email", Messages.forAccountError(e));
                        return;
                    }
                }
            }
            Optional<String> next = Alerts.choose(owner, "Confirm Your Email",
                    typed.isPresent() ? "That code did not work." : "No code entered.", "What now?", List.of(AGAIN, NEW_CODE, LATER));
            if (next.isEmpty() || LATER.equals(next.get())) {
                Alerts.info(owner, "Confirm Your Email", "You can confirm your email later: open Security and press Verify Email.");
                return;
            }
            if (NEW_CODE.equals(next.get())) {
                try {
                    security.sendEmailCode(session).join();
                } catch (CompletionException e) {
                    Alerts.error(owner, "Confirm Your Email", Messages.forAccountError(e));
                }
            }
        }
    }
}
