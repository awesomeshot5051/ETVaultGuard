package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.KdfParameters;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * Typed results of the API calls (see docs/API.md).
 */
public final class ApiModels {

    private ApiModels() {
    }

    /**
     * Public Argon2 inputs for a username. A real and a fake account look identical.
     *
     * @param salt   16 bytes
     * @param params validated cost parameters
     * @param version parameter set version the server reported
     */
    public record Prelogin(byte[] salt, KdfParameters params, int version) {
    }

    /**
     * The three kinds of account. A hint for the UI; the server decides on every request.
     */
    public enum Role {
        USER, ADMIN, SUPERADMIN;

        /**
         * @return true for ADMIN and SUPERADMIN, the roles allowed to create admins
         */
        public boolean isAdmin() {
            return this != USER;
        }
    }

    /**
     * @param id                 user id (UUID text)
     * @param username           the canonical login name
     * @param displayName        name to show
     * @param mustChangePassword true if the user has to change the password before anything else
     * @param role               what kind of account this is
     */
    public record UserInfo(String id, String username, String displayName, boolean mustChangePassword, Role role) {
    }

    /**
     * The Argon2 parameters the server requires for a new account.
     */
    public record KdfDefaults(KdfParameters params, int version) {
    }

    /**
     * Everything the server needs to create an account. The password is not in here: only the key
     * derived from it.
     *
     * @param salt        16 random bytes chosen by the client
     * @param params      the server's current defaults, used for the derivation
     * @param authKeyText base64url auth key
     */
    public record NewAccount(String username, String displayName, byte[] salt, KdfParameters params, int version,
                             String authKeyText) {
        @Override
        public String toString() {
            return "NewAccount[username=" + username + ", authKey=redacted]";
        }
    }

    /**
     * A password change request. Only derived keys are in here, never a password.
     *
     * @param currentAuthKeyText key derived from the current password with the account's current salt
     * @param newSalt            fresh random salt
     * @param params             the server's current defaults, used for the new key
     * @param newAuthKeyText     key derived from the new password with the new salt
     */
    public record PasswordChange(String currentAuthKeyText, byte[] newSalt, KdfParameters params, int version,
                                 String newAuthKeyText) {
        @Override
        public String toString() {
            return "PasswordChange[keys=redacted]";
        }
    }

    /**
     * One row of the user list.
     *
     * @param lastLoginAt epoch milliseconds, or null (never, or not visible to the caller)
     */
    public record UserSummary(String id, String username, String displayName, Role role, String status,
                              Long lastLoginAt) {
        public boolean isEnabled() {
            return "ACTIVE".equals(status);
        }
    }

    /**
     * One permission in an access screen.
     *
     * @param granted      template: the template grants it; user: the account has it personally
     * @param fromTemplate user only: the account's template already grants it
     * @param custom       the SuperAdmin created this permission, so it can be deleted
     */
    public record AccessEntry(String key, String description, boolean granted, boolean fromTemplate, boolean custom) {
    }

    /**
     * Whether self-registration is open.
     *
     * @param mode   DISABLED, APPROVAL (an admin must approve) or OPEN (active at once)
     * @param policy the password policy to enforce when the user picks a password
     */
    public record RegistrationInfo(String mode, net.englandtechnologies.passwords.PasswordPolicy policy) {
        public boolean isOpen() {
            return "APPROVAL".equals(mode) || "OPEN".equals(mode);
        }

        public boolean needsApproval() {
            return "APPROVAL".equals(mode);
        }
    }

    /**
     * A permission set (template) and whether a given user has it.
     */
    public record TemplateRef(String name, boolean assigned) {
    }

    /**
     * What the access screen for one user needs: every permission with its state, and the custom sets.
     */
    public record UserAccess(List<AccessEntry> entries, List<TemplateRef> templates) {
    }

    /**
     * An admin that a user can send a request to.
     */
    public record AdminContact(String id, String username, String displayName) {
    }

    /**
     * An unread message.
     */
    public record Message(long id, String body, long createdAt) {
    }

    /**
     * An account the server has created.
     */
    public record CreatedUser(String id, String username, String displayName, Role role) {
    }

    /**
     * Result of a successful login. {@link #toString()} hides the token.
     */
    public record LoginResult(String token, Instant expiresAt, Duration idleTimeout, UserInfo user,
                              List<String> allowedActions) {
        @Override
        public String toString() {
            return "LoginResult[user=" + user.displayName() + ", token=redacted]";
        }
    }

    /**
     * Result of a keepalive.
     */
    public record Keepalive(Instant expiresAt, Duration idleTimeout, List<String> allowedActions) {
    }
}
