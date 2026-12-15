package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.login.LoginTranscript;
import net.englandtechnologies.crypto.login.SigningKey;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;
import net.englandtechnologies.vaultApp.api.ApiModels.V2Begin;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;

/**
 * Turns the password the person just typed into the proof a sensitive request needs ({@link PasswordProof}), by the scheme
 * the account is on: the auth key for an account on the old login, a signature over a fresh server challenge for an account
 * on v2. It does not wipe the password; the caller owns the array.
 */
public final class ReauthService {

    private final ApiClient api;
    private final Executor cryptoExecutor;

    public ReauthService(ApiClient api, Executor cryptoExecutor) {
        this.api = api;
        this.cryptoExecutor = cryptoExecutor;
    }

    /**
     * @param session the signed-in session (it supplies the username and the token)
     * @return the proof, or a future failed with {@link ApiException}
     */
    public CompletableFuture<PasswordProof> prove(Session session, char[] password) {
        String username = session.user().username();
        try {
            // With the record of v2 accounts unreadable nobody knows which proof the account needs, and guessing wrong would send an auth key.
            api.schemePins().requireReadable();
            if (api.schemePins().isV2(username)) {
                return api.beginReauth(session.token()).thenApplyAsync(begin -> v2(session, begin, password), cryptoExecutor);
            }
            return api.prelogin(username).thenApplyAsync(pre -> v1(pre, password), cryptoExecutor);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    private static PasswordProof v1(Prelogin pre, char[] password) {
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, pre.salt(), pre.params())) {
            return PasswordProof.v1(keys.authKeyText());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }

    private PasswordProof v2(Session session, V2Begin begin, char[] password) {
        V2Signer.check(api, session.user().username(), begin);
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, begin.salt(), begin.params());
             SigningKey key = SigningKey.fromSeed(keys.signSeedCopy())) {
            byte[] signature = V2Signer.sign(LoginTranscript.Purpose.REAUTH, key, begin.serverId(), begin.username(),
                    begin.challenge(), key.publicKey(), V2Signer.sessionThumbprint(api, session), begin.salt(),
                    V2Signer.kdfOf(begin));
            return PasswordProof.v2(begin.challenge(), signature);
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }
}
