package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.vault.KeySlot;
import net.englandtechnologies.crypto.vault.KeyWrapper;
import net.englandtechnologies.crypto.vault.SlotType;
import net.englandtechnologies.crypto.vault.VaultException;
import net.englandtechnologies.vaultApp.api.ApiModels.KdfDefaults;
import net.englandtechnologies.vaultApp.api.ApiModels.PasswordChange;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;
import net.englandtechnologies.vaultApp.api.ApiModels.VaultSlots;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executor;
import java.util.function.Consumer;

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
 * <p>If the account has a vault, the same request carries the new PASSWORD key slot: the vault key is opened with
 * the old password's key, wrapped again for the new password, opened once more as a check, and sent with the new
 * password key, so the server stores both or neither. No file is touched (docs/CRYPTO.md). An account without a
 * vault, or a server that is older than the vault, sends the change as before.</p>
 *
 * <p>Both password arrays are wiped when the call ends. A wrong current password arrives as
 * {@link ApiException.Kind#INVALID_CREDENTIALS}.</p>
 */
public final class PasswordService {

    private final ApiClient api;
    private final VaultApi vaultApi;
    private final Executor cryptoExecutor;
    private final Consumer<Session> afterVaultSlotChanged;
    private final SecureRandom random = new SecureRandom();

    /**
     * Without vault support: every change is sent without a key slot.
     */
    public PasswordService(ApiClient api, Executor cryptoExecutor) {
        this(api, null, cryptoExecutor, null);
    }

    /**
     * @param vaultApi              reads the account's key slots, or null for no vault support
     * @param afterVaultSlotChanged called after a change that replaced the key slot, so the local copy can be refreshed
     */
    public PasswordService(ApiClient api, VaultApi vaultApi, Executor cryptoExecutor,
                           Consumer<Session> afterVaultSlotChanged) {
        this.api = api;
        this.vaultApi = vaultApi;
        this.cryptoExecutor = cryptoExecutor;
        this.afterVaultSlotChanged = afterVaultSlotChanged;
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
            // The new password's settings may not be weaker than the account has now, and may not be below the floor.
            CompletableFuture<KdfDefaults> defaults = api.kdfDefaults().thenApply(d -> {
                api.guard().checkNewPassword(session.user().username(), d);
                return d;
            });
            CompletableFuture<VaultSlots> slots = currentSlots(session);
            result = pre.thenCombine(defaults, (p, d) -> new Object[]{p, d})
                    .thenCombine(slots, (pair, s) -> new Object[]{pair[0], pair[1], s})
                    .thenApplyAsync(parts -> derive(session, (Prelogin) parts[0], (KdfDefaults) parts[1],
                            (VaultSlots) parts[2], current, next), cryptoExecutor)
                    .thenCompose(change -> api.changePassword(session.token(), change)
                            .thenRun(() -> {
                                api.guard().remember(session.user().username(), change.params(), change.version());
                                if (change.vaultSlot() != null && afterVaultSlotChanged != null) {
                                    afterVaultSlotChanged.accept(session);
                                }
                            }));
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((v, error) -> {
            Arrays.fill(current, '\0');
            Arrays.fill(next, '\0');
        });
    }

    /**
     * The account's key slots, or null when there is nothing to carry: no vault support, no vault yet, a server
     * that does not know slots (404), or an account that may not use the vault (403). Any other failure stops the change.
     */
    private CompletableFuture<VaultSlots> currentSlots(Session session) {
        if (vaultApi == null) {
            return CompletableFuture.completedFuture(null);
        }
        return vaultApi.slots(session.token()).handle((slots, error) -> {
            if (error == null) {
                return slots.revision() > 0 ? slots : null;
            }
            Throwable cause = error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
            if (cause instanceof ApiException api
                    && (api.kind() == ApiException.Kind.UNSUPPORTED || api.kind() == ApiException.Kind.FORBIDDEN)) {
                return null;
            }
            throw error instanceof CompletionException ce ? ce : new CompletionException(error);
        });
    }

    private PasswordChange derive(Session session, Prelogin pre, KdfDefaults defaults, VaultSlots slots, char[] current,
                                  char[] next) {
        byte[] newSalt = new byte[ClientKeyDerivation.SALT_BYTES];
        random.nextBytes(newSalt);
        byte[] oldEnc = null;
        byte[] newEnc = null;
        try (DerivedKeys oldKeys = ClientKeyDerivation.derive(current, pre.salt(), pre.params());
             DerivedKeys newKeys = ClientKeyDerivation.derive(next, newSalt, defaults.params())) {
            if (slots == null) {
                return new PasswordChange(oldKeys.authKeyText(), newSalt, defaults.params(), defaults.version(),
                        newKeys.authKeyText());
            }
            KeySlot password = slots.slots().stream().filter(s -> s.type() == SlotType.PASSWORD).findFirst()
                    .orElseThrow(() -> new ApiException(ApiException.Kind.PROTOCOL, "The vault has no password slot."));
            oldEnc = oldKeys.encKeyCopy();
            newEnc = newKeys.encKeyCopy();
            KeySlot replacement = KeyWrapper.rewrap(UUID.fromString(session.user().id()), oldEnc, newEnc, password);
            return new PasswordChange(oldKeys.authKeyText(), newSalt, defaults.params(), defaults.version(),
                    newKeys.authKeyText(), slots.revision(), replacement);
        } catch (VaultException e) {
            // The vault key did not open with the current password, which means the current password is wrong.
            throw new ApiException(ApiException.Kind.INVALID_CREDENTIALS, "Invalid credentials.", e);
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        } finally {
            if (oldEnc != null) {
                Arrays.fill(oldEnc, (byte) 0);
            }
            if (newEnc != null) {
                Arrays.fill(newEnc, (byte) 0);
            }
        }
    }
}
