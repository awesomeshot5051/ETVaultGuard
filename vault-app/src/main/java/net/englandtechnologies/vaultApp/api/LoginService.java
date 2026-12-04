package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;

import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;

/**
 * The login flow: prelogin, derive the keys, login.
 *
 * <p>The password array handed to {@link #login} is wiped when the flow ends, whatever the outcome.
 * The derived keys are wiped as soon as the login request has been built. Argon2 runs on the
 * executor given at construction, never on the caller's thread.</p>
 */
public final class LoginService {

    private final ApiClient api;
    private final Executor cryptoExecutor;

    /**
     * @param api            the API client
     * @param cryptoExecutor where the slow key derivation runs (must not be the UI thread)
     */
    public LoginService(ApiClient api, Executor cryptoExecutor) {
        this.api = api;
        this.cryptoExecutor = cryptoExecutor;
    }

    /**
     * Signs in. Takes ownership of {@code password} and wipes it.
     *
     * @param username what the user typed (the server normalizes it)
     * @param password the password; wiped by this method
     * @return the session, or a future failed with {@link ApiException}
     */
    public CompletableFuture<Session> login(String username, char[] password) {
        CompletableFuture<Session> result;
        try {
            result = api.prelogin(username)
                    .thenApplyAsync(pre -> derive(password, pre), cryptoExecutor)
                    .thenCompose(derived -> {
                        try (derived) {
                            return api.login(username, derived.authKeyText());
                        }
                    })
                    .thenApply(Session::from);
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((session, error) -> Arrays.fill(password, '\0'));
    }

    private static DerivedKeys derive(char[] password, Prelogin pre) {
        try {
            return ClientKeyDerivation.derive(password, pre.salt(), pre.params());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }
}
