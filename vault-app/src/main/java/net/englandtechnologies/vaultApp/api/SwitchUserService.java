package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;

import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;

/**
 * Switch user (SuperAdmin only). The SuperAdmin proves they know their own password again: the key
 * is derived here from the password and the account's salt, and only the key is sent. The password
 * array is wiped when the call ends.
 */
public final class SwitchUserService {

    private final ApiClient api;
    private final AdminApi admin;
    private final Executor cryptoExecutor;

    public SwitchUserService(ApiClient api, AdminApi admin, Executor cryptoExecutor) {
        this.api = api;
        this.admin = admin;
        this.cryptoExecutor = cryptoExecutor;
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
            result = api.prelogin(actor.user().username())
                    .thenApplyAsync(pre -> derive(pre, password), cryptoExecutor)
                    .thenCompose(key -> admin.switchUser(actor.token(), targetUserId, key));
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((session, error) -> Arrays.fill(password, '\0'));
    }

    private static String derive(Prelogin pre, char[] password) {
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, pre.salt(), pre.params())) {
            return keys.authKeyText();
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }
}
