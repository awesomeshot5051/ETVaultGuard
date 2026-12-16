package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.vault.KeySlot;
import net.englandtechnologies.crypto.vault.RecoveryKey;
import net.englandtechnologies.crypto.vault.KeyWrapper;
import net.englandtechnologies.crypto.vault.SlotType;
import net.englandtechnologies.crypto.vault.VaultException;
import net.englandtechnologies.crypto.vault.VaultKey;
import net.englandtechnologies.vaultApp.api.ApiClient;
import net.englandtechnologies.vaultApp.api.ApiException;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;
import net.englandtechnologies.vaultApp.api.ApiModels.VaultSlots;
import net.englandtechnologies.vaultApp.api.Session;
import net.englandtechnologies.vaultApp.api.SlotBackupFailedException;
import net.englandtechnologies.vaultApp.api.VaultApi;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executor;

/**
 * Sets up, unlocks and locks the vault. The vault key is held in memory only, while unlocked, and wiped by
 * {@link #lock()}.
 *
 * <p>The key chain is {@code password -> Argon2id -> encKey -> slot key -> vault key} (docs/CRYPTO.md). The
 * server sees the {@code authKey}, never {@code encKey}, the vault key or any file. Unlocking is checked here: the
 * wrapped vault key either opens or it does not. Argon2 runs on the crypto executor, never on the UI thread, and
 * every password array handed in is wiped.</p>
 *
 * <p>When the server cannot be reached, the copy in {@link VaultCache} is used, so the vault still opens.</p>
 */
public final class VaultService {

    private static final Logger log = LoggerFactory.getLogger(VaultService.class);

    /** The vault key while unlocked, and whose it is. */
    public record Unlocked(UUID userId, VaultKey key, int keyVersion) {
    }

    /**
     * @param hasVault the account has a vault
     * @param unlocked it is open on this computer for this account
     * @param offline  the answer comes from the local copy because the server could not be reached
     */
    public record Status(boolean hasVault, boolean unlocked, boolean offline) {
    }

    /** The slots could not be opened because the account has no vault yet. */
    public static final class NoVaultException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        NoVaultException() {
            super("This account has no vault.", null, false, false);
        }
    }

    /**
     * The server returned vault key data that does not fit what this computer has already seen. Either an older copy
     * (a replay, or a server restored from a backup) or different data under the same revision. Nothing was opened.
     */
    public static final class StaleVaultDataException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        /** What was wrong. */
        public enum Reason {
            /** The server's revision is lower than one this computer has already seen. */
            OLDER_THAN_SEEN,
            /** The same revision, but the slots, salt or settings differ from what was saved. */
            CHANGED_WITHOUT_NEW_REVISION
        }

        private final Reason reason;
        private final int seenRevision;
        private final int offeredRevision;

        StaleVaultDataException(Reason reason, int seenRevision, int offeredRevision) {
            super("The server returned vault key data that does not match what this computer has seen.", null, false, false);
            this.reason = reason;
            this.seenRevision = seenRevision;
            this.offeredRevision = offeredRevision;
        }

        public Reason reason() {
            return reason;
        }

        public int seenRevision() {
            return seenRevision;
        }

        public int offeredRevision() {
            return offeredRevision;
        }
    }

    /** Too many wrong unlock attempts: wait before trying again. */
    public static final class TooManyAttemptsException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final long waitSeconds;

        TooManyAttemptsException(long waitSeconds) {
            super("Too many wrong attempts.", null, false, false);
            this.waitSeconds = waitSeconds;
        }

        public long waitSeconds() {
            return waitSeconds;
        }
    }

    private record Material(byte[] salt, net.englandtechnologies.crypto.KdfParameters params, int version,
                            VaultSlots slots, boolean offline) {
    }

    private final ApiClient api;
    private final VaultApi vaultApi;
    private final VaultCache cache;
    private final Executor crypto;
    private final net.englandtechnologies.vaultApp.api.ReauthService reauth;
    private final Path baseFolder;
    private final Path scratchDir;
    private final UnlockThrottle throttle;
    private volatile Unlocked unlocked;
    private final java.util.List<Runnable> beforeLock = new java.util.concurrent.CopyOnWriteArrayList<>();

    /**
     * @param baseFolder where vault folders go (each account gets a subfolder), or null for
     *                   {@code <app data>/users/<account id>/vault}
     * @param scratchDir where plaintext is held while a file is decrypted, or null for {@code <app data>/scratch}
     */
    public VaultService(ApiClient api, VaultApi vaultApi, VaultCache cache, Executor crypto, Path baseFolder,
                        Path scratchDir, UnlockThrottle throttle) {
        this.api = api;
        this.vaultApi = vaultApi;
        this.cache = cache;
        this.crypto = crypto;
        this.reauth = new net.englandtechnologies.vaultApp.api.ReauthService(api, crypto);
        this.baseFolder = baseFolder;
        this.scratchDir = scratchDir;
        this.throttle = throttle;
    }

    // ------------------------------------------------------------------ state

    /**
     * Asks the server whether the account has a vault. If the server cannot be reached the local copy answers.
     */
    public CompletableFuture<Status> status(Session session) {
        String id = session.user().id();
        return vaultApi.slots(session.token()).handle((slots, error) -> {
            if (error == null) {
                return new Status(slots.revision() > 0, isUnlockedFor(id), false);
            }
            Throwable cause = unwrap(error);
            if (isConnectivity(cause) && cache.load(id).isPresent()) {
                return new Status(true, isUnlockedFor(id), true);
            }
            throw rethrow(cause);
        });
    }

    public boolean isUnlockedFor(String userId) {
        Unlocked current = unlocked;
        return current != null && !current.key().isClosed() && current.userId().toString().equals(userId);
    }

    /**
     * @return the open vault for the account, or null when it is locked or belongs to someone else
     */
    public Unlocked unlockedFor(String userId) {
        return isUnlockedFor(userId) ? unlocked : null;
    }

    /**
     * Registers something that must run before the vault key is wiped: the vault window uses it to save files that are
     * open in other programs and to close the store, which both still need the key. Hooks run on the thread that locks.
     *
     * @return a call that removes the hook again
     */
    public Runnable onBeforeLock(Runnable hook) {
        beforeLock.add(hook);
        return () -> beforeLock.remove(hook);
    }

    /**
     * Wipes the vault key (after the hooks of {@link #onBeforeLock} have run, even if one of them fails). Safe to call at
     * any time, including when already locked.
     */
    public void lock() {
        for (Runnable hook : beforeLock) {
            try {
                hook.run();
            } catch (RuntimeException e) {
                log.warn("Something that runs before the vault locks failed: {}", e.toString());
            }
        }
        Unlocked current = unlocked;
        unlocked = null;
        if (current != null) {
            current.key().close();
        }
    }

    /**
     * @return the folder that holds this account's encrypted files: the one the person chose, or a subfolder of
     * the base folder (default {@code ~/ETVaultGuard Vault}) named after the account id
     */
    public Path folderFor(Session session) {
        String id = session.user().id();
        return cache.folder(id).orElseGet(() -> {
            if (baseFolder != null) {
                return baseFolder.resolve(UUID.fromString(id).toString());
            }
            return net.englandtechnologies.utilities.AppDirectories.userDir(id).resolve("vault");
        });
    }

    public void chooseFolder(Session session, Path folder) throws IOException {
        cache.setFolder(session.user().id(), folder);
    }

    /**
     * @return where plaintext is held while a file is decrypted: the configured folder, or the program's own
     * {@code scratch} folder. It is created if it does not exist.
     */
    public Path scratchDir() {
        Path folder = scratchDir != null ? scratchDir : net.englandtechnologies.utilities.AppDirectories.scratch();
        try {
            java.nio.file.Files.createDirectories(folder);
        } catch (IOException e) {
            log.warn("The scratch folder could not be created: {}", e.toString());
        }
        return folder;
    }

    // ------------------------------------------------------------------ set up

    /**
     * Creates the account's vault: a random vault key, wrapped for the password, stored on the server as the first
     * key slot. Takes ownership of {@code password} and wipes it. The server asks for the password again (as its
     * derived key), so a wrong one fails with {@link ApiException.Kind#INVALID_CREDENTIALS}.
     *
     * @throws IllegalStateException (in the future) if the password still has to be changed first
     */
    public CompletableFuture<Void> setUp(Session session, char[] password) {
        CompletableFuture<Void> result;
        try {
            if (session.user().mustChangePassword()) {
                throw new IllegalStateException("Change your password before setting up the vault.");
            }
            UUID userId = UUID.fromString(session.user().id());
            result = api.prelogin(session.user().username())
                    .thenApplyAsync(pre -> prepare(userId, pre, password), crypto)
                    .thenCompose(prepared -> proof(session, prepared, password)
                            .thenCompose(proof -> vaultApi.replace(session.token(), proof, 0, List.of(prepared.slot())))
                            .handle((stored, error) -> {
                                if (error != null) {
                                    prepared.vaultKey().close();
                                    throw rethrow(unwrap(error));
                                }
                                remember(session, prepared.pre(), stored);
                                api.guard().remember(session.user().username(), prepared.pre().params(), prepared.pre().version());
                                replaceUnlocked(new Unlocked(userId, prepared.vaultKey(), 1));
                                return null;
                            }));
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((v, error) -> Arrays.fill(password, '\0'));
    }

    private record Prepared(VaultKey vaultKey, KeySlot slot, String authKeyText, Prelogin pre) {
    }

    /**
     * The proof of the password that replacing the slots needs: the auth key already derived for an account on the old
     * login, or a v2 proof (a signature over a fresh server challenge, which derives once more) for an account on v2.
     */
    private CompletableFuture<net.englandtechnologies.vaultApp.api.PasswordProof> proof(Session session, Prepared prepared,
                                                                                         char[] password) {
        return proof(session, prepared.authKeyText(), password);
    }

    private CompletableFuture<net.englandtechnologies.vaultApp.api.PasswordProof> proof(Session session, String authKeyText,
                                                                                         char[] password) {
        try {
            api.schemePins().requireReadable();
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
        if (api.schemePins().isV2(session.user().username())) {
            return reauth.prove(session, password);
        }
        return CompletableFuture.completedFuture(net.englandtechnologies.vaultApp.api.PasswordProof.v1(authKeyText));
    }

    private Prepared prepare(UUID userId, Prelogin pre, char[] password) {
        byte[] enc = null;
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, pre.salt(), pre.params())) {
            enc = keys.encKeyCopy();
            VaultKey vk = VaultKey.generate();
            KeySlot slot = KeyWrapper.wrapPassword(userId, enc, vk, 1);
            // Open the new slot once before it is sent: a slot that could not be opened would lock the person out.
            KeyWrapper.unwrap(userId, enc, slot).close();
            return new Prepared(vk, slot, keys.authKeyText(), pre);
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        } finally {
            if (enc != null) {
                Arrays.fill(enc, (byte) 0);
            }
        }
    }

    // ------------------------------------------------------------------ unlock

    /**
     * Opens the vault with the password. Takes ownership of {@code password} and wipes it.
     *
     * @throws VaultException          (as the cause of the failed future) AUTHENTICATION_FAILED for a wrong
     *                                 password, UNSUPPORTED for a slot this version cannot open
     * @throws NoVaultException        if the account has no vault
     * @throws TooManyAttemptsException after repeated wrong passwords
     */
    public CompletableFuture<Void> unlock(Session session, char[] password) {
        CompletableFuture<Void> result;
        try {
            long wait = throttle.waitSeconds();
            if (wait > 0) {
                throw new TooManyAttemptsException(wait);
            }
            UUID userId = UUID.fromString(session.user().id());
            result = material(session)
                    .thenApplyAsync(m -> open(session, userId, m, password), crypto)
                    .thenAccept(this::replaceUnlocked);
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((v, error) -> Arrays.fill(password, '\0'));
    }

    private Unlocked open(Session session, UUID userId, Material material, char[] password) {
        if (material.slots().revision() == 0 || material.slots().slots().isEmpty()) {
            throw new NoVaultException();
        }
        KeySlot slot = material.slots().slots().stream().filter(s -> s.type() == SlotType.PASSWORD).findFirst()
                .orElseThrow(() -> new VaultException(VaultException.Kind.UNSUPPORTED,
                        "This vault has no slot that a password opens."));
        byte[] enc = null;
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, material.salt(), material.params())) {
            enc = keys.encKeyCopy();
            VaultKey vk = KeyWrapper.unwrap(userId, enc, slot);
            throttle.succeeded();
            if (!material.offline()) {
                // The wrapped key opened, so the settings from the server were the account's real ones.
                api.guard().remember(session.user().username(), material.params(), material.version());
                remember(session, new Prelogin(material.salt(), material.params(), material.version()), material.slots());
            }
            return new Unlocked(userId, vk, slot.vaultKeyVersion());
        } catch (VaultException e) {
            if (e.kind() == VaultException.Kind.AUTHENTICATION_FAILED) {
                throttle.failed();
            }
            throw e;
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        } finally {
            if (enc != null) {
                Arrays.fill(enc, (byte) 0);
            }
        }
    }

    /**
     * The account's salt, cost and slots: from the server, or from the local copy if the server cannot be reached.
     */
    private CompletableFuture<Material> material(Session session) {
        String id = session.user().id();
        return api.prelogin(session.user().username())
                .thenCombine(vaultApi.slots(session.token()),
                        (pre, slots) -> new Material(pre.salt(), pre.params(), pre.version(), slots, false))
                .handle((material, error) -> {
                    if (error == null) {
                        checkAgainstWhatWasSeen(id, material);
                        return material;
                    }
                    Throwable cause = unwrap(error);
                    if (isConnectivity(cause)) {
                        VaultCache.Entry entry = cache.load(id).orElse(null);
                        if (entry != null) {
                            return new Material(entry.salt(), entry.params(), entry.version(),
                                    new VaultSlots(entry.revision(), entry.slots(), false), true);
                        }
                    }
                    throw rethrow(cause);
                });
    }

    /**
     * Compares what the server just returned with the copy saved on this computer. A revision only ever goes up (a
     * password changed on another computer raises it), so a lower one is a replay of older data, and the same revision
     * must mean the same data. This cannot protect a brand-new computer, which has nothing to compare with.
     */
    private void checkAgainstWhatWasSeen(String userId, Material fresh) {
        VaultCache.Entry saved = cache.load(userId).orElse(null);
        if (saved == null) {
            return;
        }
        int seen = saved.revision();
        int offered = fresh.slots().revision();
        if (offered < seen) {
            throw new StaleVaultDataException(StaleVaultDataException.Reason.OLDER_THAN_SEEN, seen, offered);
        }
        if (offered == seen && !(java.util.Arrays.equals(saved.salt(), fresh.salt()) && saved.params().equals(fresh.params())
                && saved.version() == fresh.version() && saved.slots().equals(fresh.slots().slots()))) {
            throw new StaleVaultDataException(StaleVaultDataException.Reason.CHANGED_WITHOUT_NEW_REVISION, seen, offered);
        }
    }

    /**
     * Forgets the key data saved on this computer, for the case where the server was really restored from a backup. Only the
     * local copy is dropped; nothing in the vault is touched, and the next unlock saves a fresh copy.
     */
    public void forgetSavedCopy(Session session) {
        cache.forgetSlots(session.user().id());
    }

    // ------------------------------------------------------------------ after a password change

    /**
     * Refreshes the local copy after the password changed (the salt and the slot are new). Failures are logged
     * and the old copy is dropped, because a stale copy would only open with the old password.
     */
    public CompletableFuture<Void> refreshCache(Session session) {
        return api.prelogin(session.user().username())
                .thenCombine(vaultApi.slots(session.token()), (pre, slots) -> {
                    remember(session, pre, slots);
                    return (Void) null;
                })
                .exceptionally(error -> {
                    log.warn("The local vault key copy could not be refreshed after the password change: {}", unwrap(error).toString());
                    cache.forgetSlots(session.user().id());
                    return null;
                });
    }

    private void remember(Session session, Prelogin pre, VaultSlots slots) {
        // The saved revision never goes down: it is what a replay of older data is measured against.
        VaultCache.Entry existing = cache.load(session.user().id()).orElse(null);
        if (existing != null && existing.revision() > slots.revision()) {
            return;
        }
        try {
            cache.save(new VaultCache.Entry(session.user().id(), session.user().username(), pre.salt(), pre.params(),
                    pre.version(), slots.revision(), slots.slots()));
        } catch (IOException | RuntimeException e) {
            // The copy is a convenience. Failing to write it must not fail the unlock.
            log.warn("The local vault key copy could not be saved: {}", e.toString());
        }
    }

    // ------------------------------------------------------------------ the recovery key

    /**
     * @return whether the account has a recovery slot (so a recovery key can open the vault)
     */
    public CompletableFuture<Boolean> hasRecoveryKey(Session session) {
        return vaultApi.slots(session.token())
                .thenApply(slots -> slots.slots().stream().anyMatch(s -> s.type() == SlotType.RECOVERY));
    }

    /**
     * Makes a recovery key for the unlocked vault and stores the slot it opens next to the password slot, replacing an earlier recovery
     * slot (a new key makes the old one useless). The key is shown by the caller once and exists nowhere else: the server holds only the
     * slot, which it cannot open. Needs the vault to be unlocked, and the password again as a proof, like any change to the slots.
     * Takes ownership of {@code password} and wipes it.
     *
     * @return the recovery key as text, to show once. The caller must tell the person it is not shown again.
     * @throws IllegalStateException (as the cause of the failed future) if the vault is not unlocked
     * @throws ApiException          INVALID_CREDENTIALS for a wrong password, VAULT_CONFLICT if the slots changed since they were read
     */
    public CompletableFuture<String> createRecoveryKey(Session session, char[] password) {
        CompletableFuture<String> result;
        try {
            Unlocked open = unlockedFor(session.user().id());
            if (open == null) {
                throw new IllegalStateException("Unlock the vault before making a recovery key.");
            }
            UUID userId = UUID.fromString(session.user().id());
            result = api.prelogin(session.user().username())
                    .thenCombine(vaultApi.slots(session.token()), (pre, slots) -> new Object[]{pre, slots})
                    .thenApplyAsync(pair -> prepareRecovery(userId, open, (Prelogin) pair[0], (VaultSlots) pair[1], password), crypto)
                    .thenCompose(prepared -> proof(session, prepared.authKeyText(), password)
                            .thenCompose(proof -> vaultApi.replace(session.token(), proof, prepared.revision(), prepared.slots()))
                            .handle((stored, error) -> {
                                if (error != null) {
                                    prepared.key().close();
                                    throw rethrow(unwrap(error));
                                }
                                remember(session, prepared.pre(), stored);
                                String text = prepared.key().display();
                                prepared.key().close();
                                return text;
                            }));
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((v, error) -> Arrays.fill(password, '\0'));
    }

    private record PreparedRecovery(RecoveryKey key, List<KeySlot> slots, int revision, String authKeyText, Prelogin pre) {
    }

    private PreparedRecovery prepareRecovery(UUID userId, Unlocked open, Prelogin pre, VaultSlots current, char[] password) {
        RecoveryKey key = null;
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, pre.salt(), pre.params())) {
            if (current.revision() == 0 || current.slots().isEmpty()) {
                throw new NoVaultException();
            }
            key = RecoveryKey.generate();
            KeySlot recovery = KeyWrapper.wrapRecovery(userId, key, open.key(), open.keyVersion());
            List<KeySlot> slots = new java.util.ArrayList<>();
            for (KeySlot slot : current.slots()) {
                if (slot.type() != SlotType.RECOVERY) {
                    slots.add(slot);
                }
            }
            slots.add(recovery);
            return new PreparedRecovery(key, List.copyOf(slots), current.revision(), keys.authKeyText(), pre);
        } catch (IllegalArgumentException | IllegalStateException e) {
            if (key != null) {
                key.close();
            }
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        } catch (RuntimeException e) {
            if (key != null) {
                key.close();
            }
            throw e;
        }
    }

    /**
     * Opens the vault with the recovery key, for a person who has forgotten the password. Needs a signed-in session (a passkey sign-in
     * is enough). Wrong keys are counted like wrong passwords. This opens the vault only: the account's password is unchanged, because
     * changing it needs the old one.
     *
     * @param recoveryKeyText what the person typed, in any case, with or without dashes
     * @throws VaultException           (as the cause of the failed future) MALFORMED for a typing mistake, AUTHENTICATION_FAILED for a
     *                                  well-formed key that does not open it, UNSUPPORTED if the account has no recovery slot
     * @throws NoVaultException         if the account has no vault
     * @throws TooManyAttemptsException after repeated wrong keys
     */
    public CompletableFuture<Void> unlockWithRecoveryKey(Session session, String recoveryKeyText) {
        try {
            long wait = throttle.waitSeconds();
            if (wait > 0) {
                throw new TooManyAttemptsException(wait);
            }
            UUID userId = UUID.fromString(session.user().id());
            RecoveryKey key = RecoveryKey.parse(recoveryKeyText); // a typing mistake is not counted: nothing was tried
            return material(session)
                    .thenApplyAsync(m -> openWithRecovery(session, userId, m, key), crypto)
                    .whenComplete((v, error) -> key.close())
                    .thenAccept(this::replaceUnlocked);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    private Unlocked openWithRecovery(Session session, UUID userId, Material material, RecoveryKey key) {
        if (material.slots().revision() == 0 || material.slots().slots().isEmpty()) {
            throw new NoVaultException();
        }
        KeySlot slot = material.slots().slots().stream().filter(s -> s.type() == SlotType.RECOVERY).findFirst()
                .orElseThrow(() -> new VaultException(VaultException.Kind.UNSUPPORTED, "This vault has no recovery key."));
        try {
            VaultKey vk = KeyWrapper.unwrapRecovery(userId, key, slot);
            throttle.succeeded();
            if (!material.offline()) {
                remember(session, new Prelogin(material.salt(), material.params(), material.version()), material.slots());
            }
            return new Unlocked(userId, vk, slot.vaultKeyVersion());
        } catch (VaultException e) {
            if (e.kind() == VaultException.Kind.AUTHENTICATION_FAILED) {
                throttle.failed();
            }
            throw e;
        }
    }

    // ------------------------------------------------------------------ repairing the password slot

    /**
     * Makes the account's current password open the vault again, for a vault that is open already (usually through the recovery key).
     * This is what is needed after the password slot was wrapped for a password that is no longer the account's: an operator reset of
     * the account password, or a forgotten vault password. The same vault key is wrapped for the current password and replaces the
     * password slot. Every other slot (the recovery slot above all) is carried unchanged.
     *
     * <p>Before anything is sent, the old slots are copied to a dated file next to the saved copy and the copy is read back and compared
     * ({@link VaultCache#backUpSlots}); if that fails nothing is changed ({@link SlotBackupFailedException}). The server asks for the password as
     * a proof, so a mistyped password is refused there and cannot lock anyone out. An existing password slot that cannot be read at all
     * (a newer format) is never replaced, and neither is a vault whose slots hold a different vault key generation than the one open here.</p>
     *
     * <p>Takes ownership of {@code password} and wipes it. It must be the account's current password.</p>
     *
     * @return true if the password slot was replaced, false if the password already opened it (nothing was changed)
     * @throws IllegalStateException (as the cause of the failed future) if the vault is not open
     * @throws SlotBackupFailedException (as the cause) if the copy of the old slots could not be saved
     * @throws ApiException          INVALID_CREDENTIALS for a wrong password, VAULT_CONFLICT if the slots changed since they were read
     */
    public CompletableFuture<Boolean> repairPasswordSlot(Session session, char[] password) {
        CompletableFuture<Boolean> result;
        try {
            Unlocked open = unlockedFor(session.user().id());
            if (open == null) {
                throw new IllegalStateException("Unlock the vault before repairing its password.");
            }
            UUID userId = UUID.fromString(session.user().id());
            String username = session.user().username();
            result = api.prelogin(username)
                    .thenCombine(vaultApi.slots(session.token()), (pre, slots) -> new Object[]{pre, slots})
                    .thenApplyAsync(pair -> prepareRepair(session, userId, open, (Prelogin) pair[0], (VaultSlots) pair[1], password), crypto)
                    .thenCompose(prepared -> {
                        if (prepared.unchanged()) {
                            return CompletableFuture.completedFuture(false);
                        }
                        return proof(session, prepared.authKeyText(), password)
                                .thenCompose(proof -> vaultApi.replace(session.token(), proof, prepared.revision(), prepared.slots()))
                                .handle((stored, error) -> {
                                    if (error != null) {
                                        throw rethrow(unwrap(error));
                                    }
                                    remember(session, prepared.pre(), stored);
                                    // The server accepted the password as a proof under these settings, so they are the account's own.
                                    api.guard().remember(username, prepared.pre().params(), prepared.pre().version());
                                    return true;
                                });
                    });
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((v, error) -> Arrays.fill(password, '\0'));
    }

    /**
     * Makes the dated, verified copy of key slots that are about to be replaced (the same copy as before a repair). Used by a password change
     * that has to take the vault key from the recovery slot.
     *
     * @param reason lower case letters and dashes, for the file name
     * @throws IOException if the copy could not be written or does not read back the same
     */
    public void backUpSlots(Session session, byte[] salt, net.englandtechnologies.crypto.KdfParameters params, int version,
                            VaultSlots slots, String reason) throws IOException {
        String name = cache.backUpSlots(new VaultCache.Entry(session.user().id(), session.user().username(), salt, params, version,
                slots.revision(), slots.slots()), reason, java.time.Instant.now());
        log.info("The old key slots were copied to {} before they were replaced.", name);
    }

    private record PreparedRepair(boolean unchanged, List<KeySlot> slots, int revision, String authKeyText, Prelogin pre) {
    }

    private PreparedRepair prepareRepair(Session session, UUID userId, Unlocked open, Prelogin pre, VaultSlots current, char[] password) {
        if (current.revision() == 0 || current.slots().isEmpty()) {
            throw new NoVaultException();
        }
        for (KeySlot slot : current.slots()) {
            if (slot.vaultKeyVersion() != open.keyVersion()) {
                // The slots on the server hold another generation of the vault key than the one open here: wrapping this one would be wrong.
                throw new ApiException(ApiException.Kind.VAULT_CONFLICT, "The key slots changed while the vault was open.");
            }
        }
        byte[] enc = null;
        try (DerivedKeys keys = ClientKeyDerivation.derive(password, pre.salt(), pre.params())) {
            enc = keys.encKeyCopy();
            for (KeySlot slot : current.slots()) {
                if (slot.type() != SlotType.PASSWORD) {
                    continue;
                }
                try {
                    KeyWrapper.unwrap(userId, enc, slot).close();
                    return new PreparedRepair(true, current.slots(), current.revision(), keys.authKeyText(), pre);
                } catch (VaultException e) {
                    if (e.kind() != VaultException.Kind.AUTHENTICATION_FAILED) {
                        throw e; // a slot this version cannot read is never replaced
                    }
                }
            }
            KeySlot fresh = KeyWrapper.wrapPassword(userId, enc, open.key(), open.keyVersion());
            KeyWrapper.unwrap(userId, enc, fresh).close(); // a slot that could not be opened would lock the person out
            List<KeySlot> slots = new java.util.ArrayList<>();
            slots.add(fresh);
            for (KeySlot slot : current.slots()) {
                if (slot.type() != SlotType.PASSWORD) {
                    slots.add(slot);
                }
            }
            VaultCache.Entry before = new VaultCache.Entry(session.user().id(), session.user().username(), pre.salt(), pre.params(),
                    pre.version(), current.revision(), current.slots());
            try {
                String name = cache.backUpSlots(before, "repair", java.time.Instant.now());
                log.info("The old key slots were copied to {} before the password slot was replaced.", name);
            } catch (IOException e) {
                throw new SlotBackupFailedException(e);
            }
            return new PreparedRepair(false, List.copyOf(slots), current.revision(), keys.authKeyText(), pre);
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        } finally {
            if (enc != null) {
                Arrays.fill(enc, (byte) 0);
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    private void replaceUnlocked(Unlocked next) {
        Unlocked previous = unlocked;
        unlocked = next;
        if (previous != null && previous.key() != next.key()) {
            previous.key().close();
        }
    }

    private static boolean isConnectivity(Throwable cause) {
        return cause instanceof ApiException api
                && (api.kind() == ApiException.Kind.TRANSPORT || api.kind() == ApiException.Kind.SERVER_UNAVAILABLE);
    }

    private static Throwable unwrap(Throwable error) {
        return error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
    }

    private static RuntimeException rethrow(Throwable cause) {
        return cause instanceof RuntimeException runtime ? runtime : new CompletionException(cause);
    }
}
