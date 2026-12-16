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
     * @param mfaSetupRequired   a second factor is required of this account and it has none yet: it must set one up
     *                           before anything else (the server refuses everything else until then)
     */
    public record UserInfo(String id, String username, String displayName, boolean mustChangePassword, Role role,
                           boolean mfaSetupRequired) {
        public UserInfo(String id, String username, String displayName, boolean mustChangePassword, Role role) {
            this(id, username, displayName, mustChangePassword, role, false);
        }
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
     * @param email       the address to reach the person at, or null (required when registering, optional otherwise)
     */
    public record NewAccount(String username, String displayName, byte[] salt, KdfParameters params, int version,
                             String authKeyText, String email) {
        /**
         * An account without an email address.
         */
        public NewAccount(String username, String displayName, byte[] salt, KdfParameters params, int version,
                          String authKeyText) {
            this(username, displayName, salt, params, version, authKeyText, null);
        }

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
     * @param expectedRevision   the revision of the vault key slots that were read, or null without a vault
     * @param vaultSlot          the new PASSWORD key slot for the new password, or null without a vault
     */
    public record PasswordChange(String currentAuthKeyText, byte[] newSalt, KdfParameters params, int version,
                                 String newAuthKeyText, Integer expectedRevision,
                                 net.englandtechnologies.crypto.vault.KeySlot vaultSlot) {
        /**
         * A change for an account without a vault: no key slot travels with it.
         */
        public PasswordChange(String currentAuthKeyText, byte[] newSalt, KdfParameters params, int version,
                              String newAuthKeyText) {
            this(currentAuthKeyText, newSalt, params, version, newAuthKeyText, null, null);
        }

        @Override
        public String toString() {
            return "PasswordChange[keys=redacted]";
        }
    }

    /**
     * The account's vault key slots as the server holds them.
     *
     * @param revision      number of changes to the slots, 0 when the account has no vault
     * @param slots         the slots (empty when there is no vault)
     * @param syncAvailable always false in this version (reserved for a later paid feature)
     */
    public record VaultSlots(int revision, java.util.List<net.englandtechnologies.crypto.vault.KeySlot> slots,
                             boolean syncAvailable) {
        public VaultSlots {
            slots = java.util.List.copyOf(slots);
        }
    }

    /**
     * One row of the user list.
     *
     * @param lastLoginAt epoch milliseconds, or null (never, or not visible to the caller)
     */
    public record UserSummary(String id, String username, String displayName, Role role, String status,
                              Long lastLoginAt, boolean mfaRequired, boolean mfaEnabled) {
        public UserSummary(String id, String username, String displayName, Role role, String status, Long lastLoginAt) {
            this(id, username, displayName, role, status, lastLoginAt, false, false);
        }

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
    public record RegistrationInfo(String mode, net.englandtechnologies.passwords.PasswordPolicy policy, boolean passkeyLogin) {
        public RegistrationInfo(String mode, net.englandtechnologies.passwords.PasswordPolicy policy) {
            this(mode, policy, false);
        }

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
                              List<String> allowedActions) implements LoginAnswer {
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

    /**
     * What the login request answered: a session, or the demand for a second factor first.
     */
    public sealed interface LoginAnswer permits LoginResult, MfaChallenge {
    }

    /**
     * The password was right but the account has a second factor. There is no session yet.
     *
     * @param token            proves the first step to the second-factor calls; {@link #toString()} hides it
     * @param expiresInSeconds how long the person has
     * @param methods          what can be used: {@code totp}, {@code recovery}, {@code passkey}
     */
    public record MfaChallenge(String token, int expiresInSeconds, List<String> methods) implements LoginAnswer {
        public boolean offers(String method) {
            return methods.contains(method);
        }

        @Override
        public String toString() {
            return "MfaChallenge[methods=" + methods + ", token=redacted]";
        }
    }

    /**
     * The outcome of the login flow as the screens see it.
     */
    public sealed interface LoginStep permits SignedIn, SecondFactorNeeded {
    }

    public record SignedIn(Session session) implements LoginStep {
    }

    public record SecondFactorNeeded(MfaChallenge challenge) implements LoginStep {
    }

    /**
     * A passkey step that happens in the web browser: open {@code url}, then poll with {@code id}.
     */
    public record Ceremony(String id, String url, int expiresInSeconds) {
        @Override
        public String toString() {
            return "Ceremony[url=redacted]";
        }
    }

    /**
     * Progress of a passkey step started by the app.
     *
     * @param status        PENDING, DONE or FAILED
     * @param passkeyName   the new passkey's name, when a registration is DONE
     * @param recoveryCodes recovery codes created by this step (the account's first second factor), else empty
     */
    public record PasskeyProgress(String status, String passkeyName, List<String> recoveryCodes) {
        public boolean isDone() {
            return "DONE".equals(status);
        }

        public boolean isFailed() {
            return "FAILED".equals(status);
        }
    }

    public record PasskeyInfo(String id, String name, long createdAt, Long lastUsedAt) {
    }

    /**
     * Everything the Security window shows.
     *
     * @param email             the address on the account, or null
     * @param emailAvailable    the server can send the verification code
     * @param passkeysAvailable the server is set up for passkeys
     * @param loginScheme       {@code V1}, {@code V2_PENDING} or {@code V2}, or "" from a server that does not say
     */
    public record SecurityStatus(String email, boolean emailVerified, boolean emailAvailable, boolean totpEnabled,
                                 int recoveryCodesLeft, boolean passkeysAvailable, List<PasskeyInfo> passkeys,
                                 boolean mfaRequired, boolean passkeyLogin, boolean passkeyLoginAllowed, String loginScheme) {
        public boolean hasSecondFactor() {
            return totpEnabled || !passkeys.isEmpty();
        }
    }

    /**
     * The SuperAdmin's two system-wide choices about second factors.
     *
     * @param requiredFor         NONE, ADMINS (admins and the SuperAdmin) or ALL
     * @param passkeyLoginAllowed accounts may choose to sign in with a passkey instead of the password
     */
    public record MfaPolicy(String requiredFor, boolean passkeyLoginAllowed) {
    }

    /**
     * A passkey-only sign-in that was started by the app. The poll token stays in the app; the browser, which
     * only knows the address in {@code ceremony}, cannot collect the session.
     *
     * @param userCode eight characters the app shows and the person must type in the browser to approve the sign-in, or null if the
     *                 server did not send one (an older server that does not ask for it)
     */
    public record PasswordlessStart(Ceremony ceremony, String pollToken, String userCode) {

        /** The code as it is shown, in two groups of four: {@code ABCD-EFGH}. Empty when there is none. */
        public String displayCode() {
            return userCode == null ? "" : userCode.substring(0, 4) + "-" + userCode.substring(4);
        }

        @Override
        public String toString() {
            return "PasswordlessStart[redacted]";
        }
    }

    /**
     * The secret for an authenticator app, as text to type and as the address a QR code carries.
     */
    public record TotpSetup(String secret, String uri) {
        @Override
        public String toString() {
            return "TotpSetup[redacted]";
        }
    }

    /**
     * The answer to {@code POST /v2/auth/begin}, {@code /v2/auth/reauth/begin} and {@code /v2/auth/upgrade/begin}: what the
     * client needs to derive its key and sign. Every field was checked for shape before this exists; the server id and the
     * password-protection settings are checked by the caller before anything is derived or signed.
     *
     * @param serverId   the server's own name, which is inside the signed text and must equal the host of the configured address
     * @param username   the canonical username, which is inside the signed text
     * @param challenge  32 bytes, good once
     * @param salt       16 bytes
     * @param params     the account's Argon2 settings
     * @param kdfVersion the parameter set version
     */
    public record V2Begin(String serverId, int protocolVersion, String scheme, String username, byte[] challenge,
                          byte[] salt, KdfParameters params, int kdfVersion) {
        @Override
        public String toString() {
            return "V2Begin[username=" + username + ", challenge=redacted]";
        }
    }

    /**
     * A password change for an account on the v2 login: no auth key travels. The old password is proved by a signature over a
     * fresh challenge, and the new password's key is registered together with its own signature over the same challenge.
     *
     * @param reauthChallenge   the challenge from {@code /v2/auth/reauth/begin}
     * @param reauthSignature   the old login key's signature over the {@code etvg-reauth-v2} transcript
     * @param newPublicKey      the Ed25519 key derived from the new password and the new salt
     * @param newKeySignature   that key's signature over the {@code etvg-register-v2} transcript (same challenge, new salt, new cost)
     * @param expectedRevision  the revision of the vault key slots that were read, or null without a vault
     * @param vaultSlot         the new PASSWORD key slot, or null without a vault
     */
    public record PasswordChangeV2(byte[] reauthChallenge, byte[] reauthSignature, byte[] newPublicKey, byte[] newKeySignature,
                                   byte[] newSalt, KdfParameters params, int version, Integer expectedRevision,
                                   net.englandtechnologies.crypto.vault.KeySlot vaultSlot) {
        @Override
        public String toString() {
            return "PasswordChangeV2[keys=redacted]";
        }
    }

    /**
     * The answer to {@code POST /v2/auth/register/begin}: the challenge the new key must sign, and the names that are inside the
     * signed text. The salt and the cost are not here: the client chooses the salt and takes the cost from the server's defaults, as at
     * the old registration.
     */
    public record RegisterBegin(String serverId, String username, byte[] challenge) {
        @Override
        public String toString() {
            return "RegisterBegin[username=" + username + ", challenge=redacted]";
        }
    }

    /**
     * Everything the server needs to create an account on the v2 login. The password is not in here, and neither is any auth key:
     * only the public key and a signature that proves the key is held.
     */
    public record NewV2Account(String username, String displayName, String email, byte[] salt, KdfParameters params, int version,
                               byte[] publicKey, byte[] challenge, byte[] signature) {
        @Override
        public String toString() {
            return "NewV2Account[username=" + username + ", keys=redacted]";
        }
    }
}
