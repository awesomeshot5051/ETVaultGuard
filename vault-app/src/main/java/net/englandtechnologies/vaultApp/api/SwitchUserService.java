package net.englandtechnologies.vaultApp.api;

import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;

/**
 * Switch user (SuperAdmin only). The SuperAdmin proves they know their own password again, in the form their account's
 * scheme needs ({@link ReauthService}): only a key or a signature is sent, never the password. The password array is wiped
 * when the call ends. The switched session is tied to the SuperAdmin's own install key by the server, so this client keeps
 * using proofs for it.
 */
public final class SwitchUserService {

    private final AdminApi admin;
    private final ReauthService reauth;

    public SwitchUserService(ApiClient api, AdminApi admin, Executor cryptoExecutor) {
        this.admin = admin;
        this.reauth = new ReauthService(api, cryptoExecutor);
    }

    /**
     * Takes ownership of {@code password} and wipes it.
     *
     * @param actor the SuperAdmin's session
     * @return the new session for the target user, or a future failed with {@link ApiException}
     *         ({@code INVALID_CREDENTIALS} if the password is wrong)
     */
    public CompletableFuture<Session> switchTo(Session actor, String targetUserId, char[] password) {
        CompletableFuture<Session> result;
        try {
            result = reauth.prove(actor, password).thenCompose(proof -> admin.switchUser(actor.token(), targetUserId, proof));
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((session, error) -> Arrays.fill(password, '\0'));
    }
}
