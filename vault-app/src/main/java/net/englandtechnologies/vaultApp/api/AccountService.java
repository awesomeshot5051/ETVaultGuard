package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.login.LoginTranscript;
import net.englandtechnologies.crypto.login.SigningKey;
import net.englandtechnologies.vaultApp.api.ApiModels.CreatedUser;
import net.englandtechnologies.vaultApp.api.ApiModels.KdfDefaults;
import net.englandtechnologies.vaultApp.api.ApiModels.NewAccount;
import net.englandtechnologies.vaultApp.api.ApiModels.NewV2Account;
import net.englandtechnologies.vaultApp.api.ApiModels.RegisterBegin;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executor;

/**
 * Creates accounts (users and admins; the SuperAdmin is created on the server). Like login, the password never leaves this machine.
 *
 * <p><b>v2 first.</b> The client asks the server for a registration challenge ({@code /v2/auth/register/begin}), fetches the server's
 * Argon2 defaults, picks a random salt, derives the account's Ed25519 key from the password, and sends the username, the salt and cost,
 * the <em>public</em> key and a signature that proves the key is held. No auth key is derived or sent, and the server stores none. The
 * account is a v2 account from its first moment, so this computer pins it as such ({@link SchemePins}).</p>
 *
 * <p><b>The old registration is an explicit fallback.</b> It is used only when the server has no v2 registration at all (the challenge
 * request answers 404, an older server). Every other failure of the v2 path (a wrong server name, weaker settings than allowed, a rate
 * limit, a refused signature) ends the call: nothing is retried with an auth key.</p>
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
        CompletableFuture<CreatedUser> result;
        try {
            result = api.beginRegistration(username).handle((begin, error) -> {
                if (error == null) {
                    return prepareV2(username, displayName, email, password, begin, api.binding().isBound(token))
                            .thenCompose(account -> api.createUserV2(token, role, enabled, account)
                                    .thenApply(created -> {
                                        api.schemePins().raise(created.username(), SchemePins.State.V2);
                                        return created;
                                    }));
                }
                if (unwrap(error).kind() == ApiException.Kind.UNSUPPORTED) {
                    return createUserV1(token, role, enabled, username, displayName, email, password);
                }
                return CompletableFuture.<CreatedUser>failedFuture(unwrap(error));
            }).thenCompose(future -> future);
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return finish(password, result);
    }

    /**
     * Registers a new account for the person using this computer (no session needed). Takes
     * ownership of {@code password} and wipes it. The email address is required by the server.
     *
     * @return ACTIVE (they can sign in now) or PENDING (an administrator must approve first)
     */
    public CompletableFuture<String> register(String username, String displayName, String email, char[] password) {
        CompletableFuture<String> result;
        try {
            result = api.beginRegistration(username).handle((begin, error) -> {
                if (error == null) {
                    return prepareV2(username, displayName, email, password, begin, false)
                            .thenCompose(account -> api.registerV2(account).thenApply(status -> {
                                // The person created the account with these settings, so they are the account's real ones.
                                api.guard().remember(account.username(), account.params(), account.version());
                                api.schemePins().raise(account.username(), SchemePins.State.V2);
                                return status;
                            }));
                }
                if (unwrap(error).kind() == ApiException.Kind.UNSUPPORTED) {
                    return registerV1(username, displayName, email, password);
                }
                return CompletableFuture.<String>failedFuture(unwrap(error));
            }).thenCompose(future -> future);
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return finish(password, result);
    }

    // ------------------------------------------------------------------ v2

    /**
     * Checks the server's name and settings, then derives and signs. Nothing is derived if the name is not this server's.
     *
     * @param sessionIsBound true when an administrator's session tied to this computer's key makes the request (the proof it carries
     *                       is then part of what is signed); false for a registration, which carries a proof only when the server binds
     */
    private CompletableFuture<NewV2Account> prepareV2(String username, String displayName, String email, char[] password,
                                                      RegisterBegin begin, boolean sessionIsBound) {
        if (!api.origin().matchesServerId(begin.serverId())) {
            return CompletableFuture.failedFuture(new ApiException(ApiException.Kind.SERVER_ID_MISMATCH,
                    "The server's name in its answer is not the host of the configured server address. Nothing was signed."));
        }
        return api.kdfDefaults().thenApplyAsync(defaults -> deriveV2(username, displayName, email, password, begin, defaults, sessionIsBound),
                cryptoExecutor);
    }

    private NewV2Account deriveV2(String username, String displayName, String email, char[] password, RegisterBegin begin,
                                  KdfDefaults defaults, boolean sessionIsBound) {
        byte[] salt = new byte[ClientKeyDerivation.SALT_BYTES];
        random.nextBytes(salt);
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, salt, defaults.params());
             SigningKey key = SigningKey.fromSeed(keys.signSeedCopy())) {
            String thumbprint = (sessionIsBound ? api.binding().thumbprint() : api.binding().thumbprintIfBinding()).orElse("");
            byte[] signature = V2Signer.sign(LoginTranscript.Purpose.REGISTER, key, begin.serverId(), begin.username(), begin.challenge(),
                    key.publicKey(), thumbprint, salt,
                    new LoginTranscript.Kdf(defaults.version(), defaults.params().iterations(), defaults.params().memoryKiB(),
                            defaults.params().parallelism()));
            return new NewV2Account(begin.username(), displayName, email == null || email.isBlank() ? null : email.trim(), salt,
                    defaults.params(), defaults.version(), key.publicKey(), begin.challenge(), signature);
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }

    // ------------------------------------------------------------------ the old registration (explicit fallback for a server with no v2)

    private CompletableFuture<CreatedUser> createUserV1(String token, Role role, boolean enabled, String username, String displayName,
                                                        String email, char[] password) {
        return prepareV1(username, displayName, email, password).thenCompose(account -> api.createUser(token, role, enabled, account));
    }

    private CompletableFuture<String> registerV1(String username, String displayName, String email, char[] password) {
        return prepareV1(username, displayName, email, password).thenCompose(account -> api.register(account).thenApply(status -> {
            // The person created the account with these settings, so they are the account's real ones.
            api.guard().remember(account.username(), account.params(), account.version());
            return status;
        }));
    }

    private CompletableFuture<NewAccount> prepareV1(String username, String displayName, String email, char[] password) {
        try {
            api.schemePins().requireReadable(); // the old registration is a fallback too, and is not used while the record is unreadable
        } catch (ApiException e) {
            return CompletableFuture.failedFuture(e);
        }
        return api.kdfDefaults().thenApplyAsync(defaults -> deriveV1(username, displayName, email, password, defaults), cryptoExecutor);
    }

    private NewAccount deriveV1(String username, String displayName, String email, char[] password, KdfDefaults defaults) {
        byte[] salt = new byte[ClientKeyDerivation.SALT_BYTES];
        random.nextBytes(salt);
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, salt, defaults.params())) {
            return new NewAccount(username, displayName, salt, defaults.params(), defaults.version(),
                    keys.authKeyText(), email == null || email.isBlank() ? null : email.trim());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }

    private static ApiException unwrap(Throwable error) {
        Throwable cause = error;
        while (cause instanceof CompletionException && cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause instanceof ApiException api ? api
                : new ApiException(ApiException.Kind.PROTOCOL, "Registration failed: " + cause.getClass().getSimpleName(), cause);
    }

    private static <T> CompletableFuture<T> finish(char[] password, CompletableFuture<T> result) {
        return result.whenComplete((value, error) -> Arrays.fill(password, '\0'));
    }
}
