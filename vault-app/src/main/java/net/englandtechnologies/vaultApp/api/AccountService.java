package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.vaultApp.api.ApiModels.CreatedUser;
import net.englandtechnologies.vaultApp.api.ApiModels.KdfDefaults;
import net.englandtechnologies.vaultApp.api.ApiModels.NewAccount;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;

/**
 * Creates accounts (users and admins; the SuperAdmin is created on the server). Like login, the password never leaves this machine: the client fetches the
 * server's Argon2 parameters, picks a random salt, derives the auth key, and sends only the salt,
 * the parameters and the auth key. The password array is wiped when the call ends.
 */
public final class AccountService {

    private final ApiClient api;
    private final Executor cryptoExecutor;
    private final SecureRandom random = new SecureRandom();

    /**
     * @param api            the API client
     * @param cryptoExecutor where the slow key derivation runs (must not be the UI thread)
     */
    public AccountService(ApiClient api, Executor cryptoExecutor) {
        this.api = api;
        this.cryptoExecutor = cryptoExecutor;
    }

    /**
     * Creates a user or an admin as the signed-in user. Takes ownership of {@code password}.
     *
     * @param token the session token of the signed-in creator
     * @param email the new user's address, or null
     * @param role    USER or ADMIN
     * @param enabled false creates the account disabled
     */
    public CompletableFuture<CreatedUser> createUser(String token, Role role, boolean enabled, String username,
                                                     String displayName, String email, char[] password) {
        if (role == Role.SUPERADMIN) {
            Arrays.fill(password, '\0');
            return CompletableFuture.failedFuture(new IllegalArgumentException("A SuperAdmin cannot be created here."));
        }
        return finish(password, prepare(username, displayName, email, password)
                .thenCompose(account -> api.createUser(token, role, enabled, account)));
    }

    /**
     * Registers a new account for the person using this computer (no session needed). Takes
     * ownership of {@code password} and wipes it. The email address is required by the server.
     *
     * @return ACTIVE (they can sign in now) or PENDING (an administrator must approve first)
     */
    public CompletableFuture<String> register(String username, String displayName, String email, char[] password) {
        return finish(password, prepare(username, displayName, email, password)
                .thenCompose(account -> api.register(account).thenApply(status -> {
                    // The person created the account with these settings, so they are the account's real ones.
                    api.guard().remember(account.username(), account.params(), account.version());
                    return status;
                })));
    }

    private CompletableFuture<NewAccount> prepare(String username, String displayName, String email, char[] password) {
        return api.kdfDefaults().thenApplyAsync(defaults -> derive(username, displayName, email, password, defaults),
                cryptoExecutor);
    }

    private NewAccount derive(String username, String displayName, String email, char[] password, KdfDefaults defaults) {
        byte[] salt = new byte[ClientKeyDerivation.SALT_BYTES];
        random.nextBytes(salt);
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, salt, defaults.params())) {
            return new NewAccount(username, displayName, salt, defaults.params(), defaults.version(),
                    keys.authKeyText(), email == null || email.isBlank() ? null : email.trim());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }

    private static <T> CompletableFuture<T> finish(char[] password, CompletableFuture<T> result) {
        return result.whenComplete((value, error) -> Arrays.fill(password, '\0'));
    }
}
