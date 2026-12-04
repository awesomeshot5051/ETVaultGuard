package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.vaultApp.api.ApiModels.KdfDefaults;
import net.englandtechnologies.vaultApp.api.ApiModels.PasswordChange;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;

/**
 * Changes the signed-in user's own password. Like login, no password leaves this machine:
 *
 * <ol>
 * <li>prelogin gives the account's current salt and parameters, from which the key for the
 * <em>current</em> password is derived (proof that the user knows it)</li>
 * <li>the server's defaults and a fresh random salt give the key for the <em>new</em> password</li>
 * <li>only the two keys and the new salt go to the server</li>
 * </ol>
 *
 * <p>Both password arrays are wiped when the call ends. A wrong current password arrives as
 * {@link ApiException.Kind#INVALID_CREDENTIALS}.</p>
 */
public final class PasswordService {

    private final ApiClient api;
    private final Executor cryptoExecutor;
    private final SecureRandom random = new SecureRandom();

    public PasswordService(ApiClient api, Executor cryptoExecutor) {
        this.api = api;
        this.cryptoExecutor = cryptoExecutor;
    }

    /**
     * Takes ownership of both arrays and wipes them.
     *
     * @param session the signed-in session (supplies the username and the token)
     */
    public CompletableFuture<Void> changePassword(Session session, char[] current, char[] next) {
        CompletableFuture<Void> result;
        try {
            CompletableFuture<Prelogin> pre = api.prelogin(session.user().username());
            CompletableFuture<KdfDefaults> defaults = api.kdfDefaults();
            result = pre.thenCombine(defaults, (p, d) -> new Object[]{p, d})
                    .thenApplyAsync(pair -> derive((Prelogin) pair[0], (KdfDefaults) pair[1], current, next),
                            cryptoExecutor)
                    .thenCompose(change -> api.changePassword(session.token(), change));
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((v, error) -> {
            Arrays.fill(current, '\0');
            Arrays.fill(next, '\0');
        });
    }

    private PasswordChange derive(Prelogin pre, KdfDefaults defaults, char[] current, char[] next) {
        byte[] newSalt = new byte[ClientKeyDerivation.SALT_BYTES];
        random.nextBytes(newSalt);
        try (DerivedKeys oldKeys = ClientKeyDerivation.derive(current, pre.salt(), pre.params());
             DerivedKeys newKeys = ClientKeyDerivation.derive(next, newSalt, defaults.params())) {
            return new PasswordChange(oldKeys.authKeyText(), newSalt, defaults.params(), defaults.version(),
                    newKeys.authKeyText());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }
}
