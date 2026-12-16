package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.login.LoginTranscript;
import net.englandtechnologies.crypto.login.SigningKey;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;
import net.englandtechnologies.vaultApp.api.ApiModels.V2Begin;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executor;

/**
 * The login flow (docs/LOGIN_V2_PLAN.md).
 *
 * <p><b>v2 first.</b> A sign-in asks the server for a v2 challenge ({@code /v2/auth/begin}), derives the keys, signs a
 * transcript that names the server, the account, the challenge and this computer's install key, and sends the signature. No
 * password-equivalent crosses the network. If the server has no v2 login (404) the old flow runs exactly as before:
 * prelogin, auth key, login.</p>
 *
 * <p><b>No downgrade.</b> Once an account has signed in with v2 on this computer ({@link SchemePins.State#V2}) the old login
 * is never used for it again, whatever the server says: a server that suddenly offers only the old login gets
 * {@link ApiException.Kind#SCHEME_DOWNGRADE}, and a refused signature is a refused sign-in, not a reason to send the auth key.
 * Before that pin exists (first sign-in on this computer, or an account that is still on the old login) a refused v2 sign-in
 * falls back to the old login with the same derived keys; the server does not count the v2 attempt of an account that has no
 * v2 key as a wrong password.</p>
 *
 * <p><b>Upgrade.</b> After a sign-in with the old login the client registers the account's v2 key
 * ({@code /v2/auth/upgrade}, proving the old login with the auth key) and immediately signs in with v2 once, so the
 * account is not left waiting in {@code V2_PENDING}. An account with an authenticator app needs a fresh code for the
 * upgrade: the keys are then kept in memory, for at most {@value #PENDING_MINUTES} minutes, until the person gives the code
 * ({@link #upgradeAfterSecondFactor}) or declines ({@link #discardPendingUpgrade}). An upgrade that fails never fails the
 * sign-in.</p>
 *
 * <p>The password array handed to {@link #login} is wiped when the flow ends, whatever the outcome. Argon2 runs on the executor
 * given at construction, never on the caller's thread. Nothing secret is logged.</p>
 */
public final class LoginService {

    private static final Logger log = LoggerFactory.getLogger(LoginService.class);
    static final int PENDING_MINUTES = 10;
    /** The person is asked for the code once and re-asked at most twice: the third wrong code cancels the upgrade (the server counts each one). */
    static final int MAX_WRONG_CODES = 3;

    private final ApiClient api;
    private final Executor cryptoExecutor;

    /** Keys kept after an old-style sign-in until the account has been upgraded. At most one. */
    private final Object lock = new Object();
    private Pending pending;

    /**
     * @param api            the API client
     * @param cryptoExecutor where the slow key derivation runs (must not be the UI thread)
     */
    public LoginService(ApiClient api, Executor cryptoExecutor) {
        this.api = api;
        this.cryptoExecutor = cryptoExecutor;
    }

    /** The person's explicit decision to start the record of which accounts use v2 again, after it was found damaged. */
    public void resetSchemePins() {
        api.schemePins().reset();
    }

    /** The person's explicit decision to start the record of password-protection settings again, after it was found damaged. */
    public void resetKdfPins() {
        api.guard().resetPins();
    }

    private ApiException damagedPins() {
        try {
            api.schemePins().requireReadable();
        } catch (ApiException e) {
            return e;
        }
        return new ApiException(ApiException.Kind.SCHEME_PINS_DAMAGED, "The saved record of v2 accounts is damaged.");
    }

    /** @return this computer's install key state, for the login screen to report a damaged key */
    public InstallBinding installBinding() {
        return api.binding();
    }

    /** What the upgrade needs, kept only until it is done. Wipes the keys when closed. */
    private static final class Pending implements AutoCloseable {
        final String key;
        final DerivedKeys keys;
        final byte[] salt;
        final KdfParameters params;
        final int kdfVersion;
        final Instant created = Instant.now();
        volatile boolean needsCode;
        /** Wrong authenticator codes typed for this upgrade so far. */
        int wrongCodes;

        Pending(String key, DerivedKeys keys, byte[] salt, KdfParameters params, int kdfVersion) {
            this.key = key;
            this.keys = keys;
            this.salt = salt.clone();
            this.params = params;
            this.kdfVersion = kdfVersion;
        }

        boolean expired() {
            return Duration.between(created, Instant.now()).toMinutes() >= PENDING_MINUTES;
        }

        @Override
        public void close() {
            keys.close();
        }
    }

    // ------------------------------------------------------------------ sign in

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
            discardPendingUpgrade();
            result = api.beginV2(username).handle((begin, error) -> {
                if (error == null) {
                    return v2(username, password, begin);
                }
                ApiException failure = unwrap(error);
                if (failure.kind() != ApiException.Kind.UNSUPPORTED) {
                    return CompletableFuture.<ApiModels.LoginStep>failedFuture(failure);
                }
                // The server has no v2 login. With the record of v2 accounts unreadable, no account may go to the old login. For an
                // account that signed in with v2 before this is a downgrade: refuse.
                if (api.schemePins().damaged()) {
                    return CompletableFuture.<ApiModels.LoginStep>failedFuture(damagedPins());
                }
                if (api.schemePins().forbidsV1(username)) {
                    return CompletableFuture.<ApiModels.LoginStep>failedFuture(new ApiException(ApiException.Kind.SCHEME_DOWNGRADE,
                            "The account signed in with v2 before and the server now offers only the old login. Nothing was sent."));
                }
                return v1(username, password);
            }).thenCompose(future -> future);
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((session, error) -> Arrays.fill(password, '\0'));
    }

    /** The old flow, unchanged: prelogin, derive, login. For a server that has no v2 login. */
    private CompletableFuture<ApiModels.LoginStep> v1(String username, char[] password) {
        try {
            api.schemePins().requireReadable(); // with the record of v2 accounts unreadable, no account may be sent to the old login
        } catch (ApiException e) {
            return CompletableFuture.failedFuture(e);
        }
        return api.prelogin(username)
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
                .thenApply(LoginService::step);
    }

    /** The v2 flow, with the old login as the fallback for an account that has no pin. */
    private CompletableFuture<ApiModels.LoginStep> v2(String username, char[] password, V2Begin begin) {
        try {
            V2Signer.check(api, username, begin);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
        return CompletableFuture.supplyAsync(() -> derive(password, new Prelogin(begin.salt(), begin.params(), begin.kdfVersion())),
                        cryptoExecutor)
                .thenCompose(keys -> signAndSend(username, begin, keys).handle((answer, error) -> {
                    if (error == null) {
                        keys.close();
                        api.guard().remember(username, begin.params(), begin.kdfVersion());
                        api.schemePins().raise(username, SchemePins.State.V2);
                        return CompletableFuture.completedFuture(step(answer));
                    }
                    ApiException failure = unwrap(error);
                    boolean refused = failure.kind() == ApiException.Kind.INVALID_CREDENTIALS;
                    if (refused && api.schemePins().damaged()) {
                        keys.close();
                        return CompletableFuture.<ApiModels.LoginStep>failedFuture(damagedPins());
                    }
                    if (!refused || api.schemePins().forbidsV1(username)) {
                        keys.close();
                        return CompletableFuture.<ApiModels.LoginStep>failedFuture(failure);
                    }
                    // No pin: this computer has never signed this account in with v2. Try the old login with the same keys.
                    return oldLoginWithKeys(username, begin, keys, failure);
                }))
                .thenCompose(future -> future);
    }

    private CompletableFuture<ApiModels.LoginAnswer> signAndSend(String username, V2Begin begin, DerivedKeys keys) {
        byte[] signature;
        try (SigningKey key = SigningKey.fromSeed(keys.signSeedCopy())) {
            String thumbprint = api.binding().thumbprintIfBinding().orElse("");
            signature = V2Signer.sign(LoginTranscript.Purpose.LOGIN, key, begin.serverId(), begin.username(), begin.challenge(),
                    key.publicKey(), thumbprint, begin.salt(), V2Signer.kdfOf(begin));
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
        return api.loginV2(begin.username(), begin.challenge(), signature);
    }

    private CompletableFuture<ApiModels.LoginStep> oldLoginWithKeys(String username, V2Begin begin, DerivedKeys keys,
                                                                    ApiException v2Failure) {
        // The settings are the account's own (they came from the same server answer the v2 attempt used), so the same
        // keys are the old login's keys.
        return api.login(username, keys.authKeyText()).handle((answer, error) -> {
            if (error != null) {
                keys.close();
                ApiException failure = unwrap(error);
                // Both refused: say what a wrong password says, not something about the schemes.
                throw failure.kind() == ApiException.Kind.INVALID_CREDENTIALS ? v2Failure : failure;
            }
            api.guard().remember(username, begin.params(), begin.kdfVersion());
            if (api.schemePins().isV2(username)) {
                keys.close(); // already upgraded (V2_PENDING): nothing to register
                return step(answer);
            }
            Pending kept = new Pending(KdfPins.key("", username), keys, begin.salt(), begin.params(), begin.kdfVersion());
            kept.needsCode = answer instanceof ApiModels.MfaChallenge c && c.offers("totp");
            synchronized (lock) {
                closePending();
                pending = kept;
            }
            return step(answer);
        }).thenCompose(this::upgradeNowIfSignedIn);
    }

    private CompletableFuture<ApiModels.LoginStep> upgradeNowIfSignedIn(ApiModels.LoginStep step) {
        if (step instanceof ApiModels.SignedIn signedIn) {
            return autoUpgrade(signedIn.session()).thenApply(ApiModels.SignedIn::new);
        }
        return CompletableFuture.completedFuture(step);
    }

    private static ApiModels.LoginStep step(ApiModels.LoginAnswer answer) {
        return switch (answer) {
            case ApiModels.LoginResult done -> new ApiModels.SignedIn(Session.from(done));
            case ApiModels.MfaChallenge challenge -> new ApiModels.SecondFactorNeeded(challenge);
        };
    }

    // ------------------------------------------------------------------ second factor and passkeys

    /**
     * Finishes a sign-in with an authenticator-app code ({@code totp}) or a recovery code ({@code recovery}).
     */
    public CompletableFuture<Session> verifySecondFactor(ApiModels.MfaChallenge challenge, String method, String code) {
        return api.verifySecondFactor(challenge.token(), method, code).thenApply(Session::from).thenCompose(this::autoUpgrade);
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
    public CompletableFuture<Optional<Session>> pollPasskey(ApiModels.MfaChallenge challenge, ApiModels.Ceremony ceremony) {
        return api.pollPasskeySignIn(challenge.token(), ceremony.id()).thenCompose(done -> done.isPresent()
                ? autoUpgrade(Session.from(done.get())).thenApply(Optional::of)
                : CompletableFuture.completedFuture(Optional.<Session>empty()));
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
    public CompletableFuture<Optional<Session>> pollPasswordless(ApiModels.PasswordlessStart start) {
        return api.pollPasswordless(start).thenApply(done -> done.map(Session::from));
    }

    /**
     * The person's decision to accept weaker password-protection settings than this computer last saw. Nothing is
     * signed in by this: they sign in again.
     */
    public void acceptWeakerSettings(KdfRejectedException rejected) {
        if (rejected.reason() == KdfRejectedException.Reason.WEAKER_THAN_PINNED && rejected.username() != null) {
            api.guard().acceptWeaker(rejected.username(), rejected.offered(), rejected.offeredVersion());
        }
    }

    // ------------------------------------------------------------------ the upgrade

    /** How an upgrade attempt ended. */
    public enum UpgradeStatus {
        /** Registered, and the first v2 sign-in was made. {@link UpgradeOutcome#session()} is the new session if it got one. */
        UPGRADED,
        /** The account has an authenticator app: ask for a fresh code and call {@link #upgradeAfterSecondFactor}. */
        NEEDS_CODE,
        /** The code was not accepted. The keys are kept so the person can try again (twice at most). */
        WRONG_CODE,
        /** Too many wrong codes: the upgrade was cancelled and the keys wiped. The sign-in stands on the old login. */
        GAVE_UP,
        /** The password (or the code that goes with it) was not accepted by the server. Another try is allowed, up to the cap. */
        WRONG_CREDENTIALS,
        /** There is nothing to upgrade (already on v2, or the server has no v2 login). */
        NOT_APPLICABLE,
        /** It did not work. The sign-in stands as it was; the next sign-in tries again. */
        FAILED
    }

    /**
     * @param session the session to use from now on when the first v2 sign-in produced one, otherwise null (keep the old one)
     */
    public record UpgradeOutcome(UpgradeStatus status, Session session) {
    }

    /** @return true if keys are waiting for a fresh authenticator-app code to finish upgrading this session's account */
    public boolean upgradeWaitingForCode(Session session) {
        synchronized (lock) {
            return pending != null && !pending.expired() && pending.needsCode
                    && pending.key.equals(KdfPins.key("", session.user().username()));
        }
    }

    /**
     * Finishes an upgrade that needs a fresh code.
     *
     * @param method {@code totp} or {@code recovery}
     */
    public CompletableFuture<UpgradeOutcome> upgradeAfterSecondFactor(Session session, String method, String code) {
        return upgrade(session, method, code);
    }

    /** The person declined, or the program is closing: wipe the kept keys. The account stays on the old login. */
    public void discardPendingUpgrade() {
        synchronized (lock) {
            closePending();
        }
    }

    private void closePending() {
        if (pending != null) {
            pending.close();
            pending = null;
        }
    }

    private CompletableFuture<Session> autoUpgrade(Session session) {
        if (upgradeWaitingForCode(session)) {
            return CompletableFuture.completedFuture(session); // the caller asks the person for a code
        }
        return upgrade(session, null, null).thenApply(outcome -> outcome.session() != null ? outcome.session() : session);
    }

    private CompletableFuture<UpgradeOutcome> upgrade(Session session, String mfaMethod, String mfaCode) {
        Pending kept;
        synchronized (lock) {
            kept = pending;
            if (kept != null && kept.expired()) {
                closePending();
                kept = null;
            }
        }
        String username = session.user().username();
        if (kept == null || !kept.key.equals(KdfPins.key("", username))) {
            return CompletableFuture.completedFuture(new UpgradeOutcome(UpgradeStatus.NOT_APPLICABLE, null));
        }
        if (kept.needsCode && mfaCode == null) {
            return CompletableFuture.completedFuture(new UpgradeOutcome(UpgradeStatus.NEEDS_CODE, null));
        }
        Pending use = kept;
        return api.beginUpgrade(session.token()).thenCompose(begin -> {
            V2Signer.check(api, username, begin);
            if (!Arrays.equals(begin.salt(), use.salt) || !begin.params().equals(use.params)) {
                // The keys were derived with other settings than the account has now: registering them would lock the person out.
                throw new ApiException(ApiException.Kind.PROTOCOL, "The account's settings changed during sign-in.");
            }
            byte[] publicKey;
            byte[] signature;
            try (SigningKey key = SigningKey.fromSeed(use.keys.signSeedCopy())) {
                publicKey = key.publicKey();
                signature = V2Signer.sign(LoginTranscript.Purpose.REGISTER, key, begin.serverId(), begin.username(),
                        begin.challenge(), publicKey, V2Signer.sessionThumbprint(api, session), begin.salt(), V2Signer.kdfOf(begin));
            }
            return api.upgrade(session.token(), use.keys.authKeyText(), publicKey, begin.challenge(), signature, mfaMethod, mfaCode);
        }).thenCompose(done -> {
            api.schemePins().raise(username, SchemePins.State.V2_PENDING);
            return firstV2SignIn(username, use, session);
        }).handle((outcome, error) -> {
            if (error == null) {
                finish(use);
                return outcome;
            }
            ApiException failure = unwrap(error);
            if (failure.kind() == ApiException.Kind.INVALID_CREDENTIALS && mfaCode != null) {
                use.wrongCodes++;
                if (use.wrongCodes >= MAX_WRONG_CODES) {
                    // Each wrong code counts against the account on the server. Stop before repeated codes can lock it.
                    finish(use);
                    return new UpgradeOutcome(UpgradeStatus.GAVE_UP, null);
                }
                return new UpgradeOutcome(UpgradeStatus.WRONG_CODE, null); // keys stay for another try
            }
            log.warn("The login upgrade did not complete ({}); the sign-in stands as it was.", failure.kind());
            finish(use);
            return new UpgradeOutcome(UpgradeStatus.FAILED, null);
        });
    }

    // ------------------------------------------------------------------ the upgrade of an account that signed in without its password

    /** What to ask the person after a sign-in that did not use the password (a passkey alone). */
    public enum PasswordUpgradeOffer {
        /** Nothing: the account is on v2 already, or the server cannot say, or it cannot be upgraded now. */
        NONE,
        /** The account is on the old login: ask for the password once. */
        ASK_PASSWORD,
        /** The same, and the account has an authenticator app: the server also wants a fresh code. */
        ASK_PASSWORD_AND_CODE
    }

    /** Wrong passwords (or codes) typed for this upgrade: each one counts against the account on the server, so the third one ends it. */
    private final java.util.concurrent.atomic.AtomicInteger passwordUpgradeFailures = new java.util.concurrent.atomic.AtomicInteger();

    /**
     * Called after a sign-in that never used the password login (so the automatic upgrade could not run). Asks the server which scheme
     * the account is on, and remembers what it says when it is the newer one: that is how a second computer learns, and a pin only goes
     * up. Never fails and never holds the sign-in back: any problem is {@link PasswordUpgradeOffer#NONE}.
     */
    public CompletableFuture<PasswordUpgradeOffer> offerPasswordUpgrade(Session session) {
        passwordUpgradeFailures.set(0);
        String username = session.user().username();
        return api.call("GET", "/v1/account/security", session.token(), null).handle((node, error) -> {
            if (error != null) {
                return PasswordUpgradeOffer.NONE;
            }
            switch (node.path("loginScheme").asString("")) {
                case "V2" -> api.schemePins().raise(username, SchemePins.State.V2);
                case "V2_PENDING" -> api.schemePins().raise(username, SchemePins.State.V2_PENDING);
                case "V1" -> {
                    // A pin is never lowered by what a server says: an account this computer knows is on v2 is not offered the old login.
                    if (!api.schemePins().damaged() && !api.schemePins().isV2(username)) {
                        return node.path("totpEnabled").asBoolean(false) ? PasswordUpgradeOffer.ASK_PASSWORD_AND_CODE
                                : PasswordUpgradeOffer.ASK_PASSWORD;
                    }
                }
                default -> {
                    // A server that does not say: nothing to offer.
                }
            }
            return PasswordUpgradeOffer.NONE;
        });
    }

    /**
     * Moves the signed-in account to the v2 login with the password the person types now, for an account that signed in with a passkey
     * alone. The same request as the automatic upgrade ({@code /v2/auth/upgrade}: the old proof of the password, and the new key signing
     * for this request), but with no v2 sign-in afterwards, because the server refuses the password logins for such an account. The server
     * finishes the move at the first right v2 proof of the password, which the next sensitive action makes.
     *
     * <p>Takes ownership of {@code password} and wipes it. At most {@value #MAX_WRONG_CODES} wrong tries per offer: each one counts against
     * the account on the server.</p>
     *
     * @param mfaMethod {@code totp} or {@code recovery}, or null when the offer did not ask for a code
     */
    public CompletableFuture<UpgradeOutcome> upgradeWithPassword(Session session, char[] password, String mfaMethod, String mfaCode) {
        String username = session.user().username();
        CompletableFuture<UpgradeOutcome> result;
        try {
            api.schemePins().requireReadable(); // the old proof of the password is an old-login credential
            if (api.schemePins().isV2(username)) {
                result = CompletableFuture.completedFuture(new UpgradeOutcome(UpgradeStatus.NOT_APPLICABLE, null));
            } else if (passwordUpgradeFailures.get() >= MAX_WRONG_CODES) {
                result = CompletableFuture.completedFuture(new UpgradeOutcome(UpgradeStatus.GAVE_UP, null));
            } else {
                result = registerWithPassword(session, username, password, mfaMethod, mfaCode);
            }
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((outcome, error) -> Arrays.fill(password, '\0'));
    }

    private CompletableFuture<UpgradeOutcome> registerWithPassword(Session session, String username, char[] password, String mfaMethod,
                                                                   String mfaCode) {
        return api.beginUpgrade(session.token()).thenCompose(begin -> {
            V2Signer.check(api, username, begin);
            return CompletableFuture.supplyAsync(() -> derive(password, new Prelogin(begin.salt(), begin.params(), begin.kdfVersion())),
                    cryptoExecutor).thenCompose(keys -> {
                try {
                    byte[] publicKey;
                    byte[] signature;
                    try (SigningKey key = SigningKey.fromSeed(keys.signSeedCopy())) {
                        publicKey = key.publicKey();
                        signature = V2Signer.sign(LoginTranscript.Purpose.REGISTER, key, begin.serverId(), begin.username(),
                                begin.challenge(), publicKey, V2Signer.sessionThumbprint(api, session), begin.salt(), V2Signer.kdfOf(begin));
                    }
                    return api.upgrade(session.token(), keys.authKeyText(), publicKey, begin.challenge(), signature, mfaMethod, mfaCode)
                            .whenComplete((done, error) -> keys.close());
                } catch (RuntimeException e) {
                    keys.close();
                    throw e;
                }
            }).thenApply(done -> begin);
        }).handle((begin, error) -> {
            if (error == null) {
                // The server checked the old proof made with these settings, so they are the account's real ones.
                api.guard().remember(username, begin.params(), begin.kdfVersion());
                api.schemePins().raise(username, SchemePins.State.V2_PENDING);
                passwordUpgradeFailures.set(0);
                return new UpgradeOutcome(UpgradeStatus.UPGRADED, null);
            }
            ApiException failure = unwrap(error);
            if (failure.kind() == ApiException.Kind.INVALID_CREDENTIALS) {
                return passwordUpgradeFailures.incrementAndGet() >= MAX_WRONG_CODES
                        ? new UpgradeOutcome(UpgradeStatus.GAVE_UP, null) : new UpgradeOutcome(UpgradeStatus.WRONG_CREDENTIALS, null);
            }
            log.warn("The login upgrade with a typed password did not complete ({}).", failure.kind());
            return new UpgradeOutcome(UpgradeStatus.FAILED, null);
        });
    }

    private void finish(Pending used) {
        synchronized (lock) {
            if (pending == used) {
                closePending();
            } else {
                used.close();
            }
        }
    }

    /** The first v2 sign-in, which is what moves the account from V2_PENDING to V2 on the server. */
    private CompletableFuture<UpgradeOutcome> firstV2SignIn(String username, Pending use, Session oldSession) {
        return api.beginV2(username).thenCompose(begin -> {
            V2Signer.check(api, username, begin);
            return signAndSend(username, begin, use.keys).thenApply(answer -> {
                api.schemePins().raise(username, SchemePins.State.V2);
                if (answer instanceof ApiModels.LoginResult done) {
                    // The old session is no longer needed. Best effort: it expires by itself otherwise.
                    api.logout(oldSession.token()).exceptionally(e -> null);
                    return new UpgradeOutcome(UpgradeStatus.UPGRADED, Session.from(done));
                }
                // A second factor is asked for again: the account is on v2 now, and the session that exists keeps being used.
                return new UpgradeOutcome(UpgradeStatus.UPGRADED, null);
            });
        }).exceptionally(error -> {
            // Registered, but the first v2 sign-in did not happen. The account is V2_PENDING; the next sign-in completes it.
            log.warn("The first v2 sign-in after the upgrade did not complete ({}).", unwrap(error).kind());
            return new UpgradeOutcome(UpgradeStatus.UPGRADED, null);
        });
    }

    // ------------------------------------------------------------------ helpers

    private static ApiException unwrap(Throwable error) {
        Throwable cause = error;
        while (cause instanceof CompletionException && cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause instanceof ApiException api ? api
                : new ApiException(ApiException.Kind.PROTOCOL, "Login failed: " + cause.getClass().getSimpleName(), cause);
    }

    private static DerivedKeys derive(char[] password, Prelogin pre) {
        try {
            return ClientKeyDerivation.derive(password, pre.salt(), pre.params());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
        }
    }
}
