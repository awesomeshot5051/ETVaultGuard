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
     * @return the session, or the demand for a second factor first, or a future failed with {@link ApiException}
     */
    public CompletableFuture<ApiModels.LoginStep> login(String username, char[] password) {
        CompletableFuture<ApiModels.LoginStep> result;
        try {
            result = api.prelogin(username)
                    .thenCompose(pre -> CompletableFuture.supplyAsync(() -> derive(password, pre), cryptoExecutor)
                            .thenCompose(derived -> {
                                try (derived) {
                                    return api.login(username, derived.authKeyText());
                                }
                            })
                            // The server accepted the key, so these were the account's real settings: remember them.
                            .thenApply(answer -> {
                                api.guard().remember(username, pre.params(), pre.version());
                                return answer;
                            }))
                    .thenApply(answer -> switch (answer) {
                        case ApiModels.LoginResult done -> new ApiModels.SignedIn(Session.from(done));
                        case ApiModels.MfaChallenge challenge -> new ApiModels.SecondFactorNeeded(challenge);
                    });
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((session, error) -> Arrays.fill(password, '\0'));
    }

    /**
     * Finishes a sign-in with an authenticator-app code ({@code totp}) or a recovery code ({@code recovery}).
     */
    /**
     * The person's decision to accept weaker password-protection settings than this computer last saw. Nothing is
     * signed in by this: they sign in again.
     */
    public void acceptWeakerSettings(KdfRejectedException rejected) {
        if (rejected.reason() == KdfRejectedException.Reason.WEAKER_THAN_PINNED && rejected.username() != null) {
            api.guard().acceptWeaker(rejected.username(), rejected.offered(), rejected.offeredVersion());
        }
    }

    public CompletableFuture<Session> verifySecondFactor(ApiModels.MfaChallenge challenge, String method, String code) {
        return api.verifySecondFactor(challenge.token(), method, code).thenApply(Session::from);
    }

    /**
     * Starts the passkey step. The caller opens {@link ApiModels.Ceremony#url()} in a web browser and then polls.
     */
    public CompletableFuture<ApiModels.Ceremony> startPasskey(ApiModels.MfaChallenge challenge) {
        return api.startPasskeySignIn(challenge.token());
    }

    /**
     * @return the session once the browser has finished, or empty while it has not
     */
    public CompletableFuture<java.util.Optional<Session>> pollPasskey(ApiModels.MfaChallenge challenge, ApiModels.Ceremony ceremony) {
        return api.pollPasskeySignIn(challenge.token(), ceremony.id()).thenApply(done -> done.map(Session::from));
    }

    /**
     * Starts a sign-in with a passkey alone. The caller opens the address in a web browser and then polls.
     */
    public CompletableFuture<ApiModels.PasswordlessStart> startPasswordless() {
        return api.startPasswordless();
    }

    /**
     * @return the session once the browser has finished, or empty while it has not
     */
    public CompletableFuture<java.util.Optional<Session>> pollPasswordless(ApiModels.PasswordlessStart start) {
        return api.pollPasswordless(start).thenApply(done -> done.map(Session::from));
    }

    private static DerivedKeys derive(char[] password, Prelogin pre) {
        try {
            return ClientKeyDerivation.derive(password, pre.salt(), pre.params());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }
}
