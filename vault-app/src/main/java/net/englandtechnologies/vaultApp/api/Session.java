package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.vaultApp.api.ApiModels.Keepalive;
import net.englandtechnologies.vaultApp.api.ApiModels.LoginResult;
import net.englandtechnologies.vaultApp.api.ApiModels.UserInfo;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * Immutable snapshot of a signed-in session. The token lives in memory only and is hidden from
 * {@link #toString()}. A keepalive produces a new snapshot through {@link #refreshed(Keepalive)}.
 *
 * @param token          opaque bearer token
 * @param user           who is signed in
 * @param expiresAt      hard end of the session, never extended
 * @param idleTimeout    the session also ends this long after the last keepalive
 * @param allowedActions UI hint only; the server decides on every real request
 */
public record Session(String token, UserInfo user, Instant expiresAt, Duration idleTimeout,
                      List<String> allowedActions) {

    public Session {
        allowedActions = List.copyOf(allowedActions);
    }

    static Session from(LoginResult login) {
        return new Session(login.token(), login.user(), login.expiresAt(), login.idleTimeout(),
                login.allowedActions());
    }

    Session withPasswordChanged() {
        UserInfo u = user;
        return new Session(token, new UserInfo(u.id(), u.username(), u.displayName(), false, u.role(), u.mfaSetupRequired()),
                expiresAt, idleTimeout, allowedActions);
    }

    Session withUsername(String username) {
        UserInfo u = user;
        return new Session(token, new UserInfo(u.id(), username, u.displayName(), u.mustChangePassword(), u.role(), u.mfaSetupRequired()),
                expiresAt, idleTimeout, allowedActions);
    }

    Session refreshed(Keepalive keepalive) {
        return new Session(token, user, keepalive.expiresAt(), keepalive.idleTimeout(), keepalive.allowedActions());
    }

    @Override
    public String toString() {
        return "Session[user=" + user.displayName() + ", expiresAt=" + expiresAt + ", token=redacted]";
    }
}
