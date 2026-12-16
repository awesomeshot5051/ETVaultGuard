package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.login.Dpop;
import net.englandtechnologies.crypto.login.DpopProofBuilder;
import net.englandtechnologies.crypto.login.InstallKeyStore;
import net.englandtechnologies.crypto.login.SigningKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;

/**
 * Everything the client knows about binding sessions to this computer's install key (docs/LOGIN_V2_PLAN.md section 6):
 * the key and the proof builder, the latest server nonce, whether the server has shown that it binds, which session
 * tokens are bound, and how far this computer's clock is from the server's.
 *
 * <p>Proofs are made only when there is a key <em>and</em> the server has sent a {@code DPoP-Nonce} (it only does when its
 * binding is on). Without either, requests go out exactly as before and the session is unbound; whether that is accepted is
 * the server's setting.</p>
 *
 * <p>If the key file is damaged the binding is off for this run, and the key is replaced only by
 * {@link #repairDamagedKey}, which does nothing unless the person confirms.</p>
 */
public final class InstallBinding {

    private static final Logger log = LoggerFactory.getLogger(InstallBinding.class);
    /** A nonce or token longer than this is not a real one; the value is ignored. */
    private static final int MAX_NONCE_CHARS = 64;

    public enum State {
        /** A key is loaded: proofs are made when the server binds. */
        READY,
        /** A key file exists but cannot be used. Nothing is bound until the person agrees to replace it. */
        DAMAGED,
        /** No key could be created or read (a read-only folder, for example). Nothing is bound. */
        UNAVAILABLE,
        /** Built without a key store (tests, or a client that does not bind). */
        OFF
    }

    private final InstallKeyStore store;
    private final Clock clock;
    private volatile State state;
    private volatile SigningKey key;
    private volatile DpopProofBuilder builder;
    private volatile String nonce;
    private volatile boolean serverBinds;
    private volatile long clockSkewSeconds;
    private final Set<String> boundTokens = ConcurrentHashMap.newKeySet();

    private InstallBinding(InstallKeyStore store, State state, SigningKey key, Clock clock) {
        this.store = store;
        this.state = state;
        this.clock = clock;
        install(key);
    }

    /** No key, no proofs. */
    public static InstallBinding off() {
        return new InstallBinding(null, State.OFF, null, Clock.systemUTC());
    }

    /** A binding with a ready key and no store (tests). */
    public static InstallBinding withKey(SigningKey key) {
        return withKey(key, Clock.systemUTC());
    }

    /** A binding with a ready key and a given clock, for tests of a computer whose clock is wrong. */
    static InstallBinding withKey(SigningKey key, Clock clock) {
        return new InstallBinding(null, State.READY, key, clock);
    }

    /**
     * Loads the install key, creating one on the first run. A damaged file is reported as {@link State#DAMAGED} and is left
     * exactly as it is.
     */
    public static InstallBinding open(InstallKeyStore store) {
        try {
            Optional<SigningKey> existing = store.load();
            SigningKey key = existing.isPresent() ? existing.get() : store.create();
            return new InstallBinding(store, State.READY, key, Clock.systemUTC());
        } catch (InstallKeyStore.InstallKeyException e) {
            log.warn("The install key is not available ({}). Sessions will not be bound to this computer.",
                    e.isDamaged() ? "damaged" : "cannot be stored");
            return new InstallBinding(store, e.isDamaged() ? State.DAMAGED : State.UNAVAILABLE, null, Clock.systemUTC());
        }
    }

    private void install(SigningKey newKey) {
        this.key = newKey;
        this.builder = newKey == null ? null : new DpopProofBuilder(newKey, clock, new SecureRandom());
    }

    public State state() {
        return state;
    }

    /**
     * @return where the install key is kept, in words for the person (for example "the system keyring (libsecret)"), or empty when there
     * is no store. Never says anything about the key itself.
     */
    public Optional<String> storage() {
        return store == null ? Optional.empty() : Optional.of(store.protection());
    }

    // ------------------------------------------------------------------ the damaged key

    /** What the person must be told before a damaged key is replaced. */
    public static String damagedKeyWarning() {
        return "The key that ties your sign-ins to this computer is damaged, so sign-ins are not being tied to this computer. "
                + "You can replace it with a new one. Replacing it does not change your password or your files, but every "
                + "sign-in session that was tied to the old key stops working, and you sign in again. "
                + "If you cancel, you can still sign in, but without the protection of the key, and some servers refuse that.";
    }

    /**
     * Replaces a damaged key with a new one, but only if {@code confirmed} says the person agreed. Without the person's
     * explicit yes this does nothing at all: the damaged file is not touched.
     *
     * @return true if a new key is now in use
     */
    public boolean repairDamagedKey(BooleanSupplier confirmed) {
        if (state != State.DAMAGED || store == null) {
            return false;
        }
        if (!confirmed.getAsBoolean()) {
            return false;
        }
        try {
            SigningKey fresh = store.replaceDamaged();
            boundTokens.clear();
            install(fresh);
            state = State.READY;
            return true;
        } catch (InstallKeyStore.InstallKeyException e) {
            log.warn("The damaged install key could not be replaced.");
            state = State.UNAVAILABLE;
            return false;
        }
    }

    // ------------------------------------------------------------------ proofs

    /** @return true if requests that carry a session token or sign in should carry a proof */
    public boolean canProve() {
        return builder != null && serverBinds;
    }

    DpopProofBuilder builder() {
        return builder;
    }

    /** @return the thumbprint the next login would be bound to, or empty if no proof would be sent */
    public Optional<String> thumbprintIfBinding() {
        SigningKey current = key;
        return canProve() ? Optional.of(current.thumbprint()) : Optional.empty();
    }

    /** @return the thumbprint of the install key if there is one, bound or not */
    public Optional<String> thumbprint() {
        SigningKey current = key;
        return current == null ? Optional.empty() : Optional.of(current.thumbprint());
    }

    String nonce() {
        return nonce;
    }

    /** Called with the value of every {@code DPoP-Nonce} header, on every response including errors. */
    void acceptNonce(String value) {
        if (value == null || value.isEmpty() || value.length() > MAX_NONCE_CHARS || !isBase64Url(value)) {
            return;
        }
        nonce = value;
        serverBinds = true;
    }

    public boolean serverBinds() {
        return serverBinds;
    }

    // ------------------------------------------------------------------ bound tokens

    void markBound(String token) {
        boundTokens.add(fingerprint(token));
    }

    boolean isBound(String token) {
        return token != null && boundTokens.contains(fingerprint(token));
    }

    void forget(String token) {
        if (token != null) {
            boundTokens.remove(fingerprint(token));
        }
    }

    private static String fingerprint(String token) {
        return Dpop.digestClaim(token.getBytes(StandardCharsets.UTF_8));
    }

    // ------------------------------------------------------------------ the clock

    /** This computer's time, which is also what the proofs' {@code iat} is made from. */
    Instant now() {
        return clock.instant();
    }

    /** Records how far this computer's clock is from the server's, from a response's {@code Date} header. */
    void observeServerTime(Instant serverTime, Instant localNow) {
        clockSkewSeconds = Duration.between(serverTime, localNow).toSeconds();
    }

    /** @return seconds this computer's clock is ahead of the server's (negative: behind), as of the last response */
    public long clockSkewSeconds() {
        return clockSkewSeconds;
    }

    private static boolean isBase64Url(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
                return false;
            }
        }
        return true;
    }
}
