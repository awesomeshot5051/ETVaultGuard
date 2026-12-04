package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.api.ApiModels.Keepalive;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Owns the signed-in session: keeps it alive while the user is active and ends it when the user is
 * idle, the server says it is invalid, or it passes its hard expiry. It has no UI types, so the
 * callbacks run on a background thread. The UI must hop to its own thread.
 *
 * <p>Keepalives are sent at a third of the idle timeout, and only if the user did something
 * ({@link #touch()}) within that timeout.</p>
 *
 * <p><b>Switched user.</b> When the SuperAdmin switches to another user ({@link #startSwitched}),
 * the SuperAdmin's own session is kept (and kept alive) in {@code original} while the switched
 * session becomes {@link #current()}. If the switched session ends by itself the SuperAdmin is
 * put back ({@link EndReason#SWITCH_ENDED}); if the SuperAdmin's own session ends, everything ends.</p>
 */
public final class SessionManager {

    /**
     * Why a session ended without the user pressing Logout.
     */
    public enum EndReason {
        IDLE, EXPIRED, REVOKED, CONNECTION_LOST,
        /** The switched-user session ended and the SuperAdmin is back in their own session. */
        SWITCH_ENDED
    }

    private final ApiClient api;
    private final ScheduledExecutorService scheduler;
    private final Consumer<EndReason> onEnded;

    private final Object lock = new Object();
    private Session session;
    private Session original;
    private Instant lastActivity;
    private Instant lastServerContact;
    private Instant lastOriginalContact;
    private ScheduledFuture<?> task;

    /**
     * @param api       the API client
     * @param scheduler a scheduler owned by the application
     * @param onEnded   called once per ending, on a background thread, when a session ends by itself
     */
    public SessionManager(ApiClient api, ScheduledExecutorService scheduler, Consumer<EndReason> onEnded) {
        this.api = api;
        this.scheduler = scheduler;
        this.onEnded = onEnded;
    }

    /**
     * Starts managing a freshly logged-in session.
     */
    public void start(Session newSession) {
        synchronized (lock) {
            cancelTask();
            session = newSession;
            original = null;
            lastActivity = Instant.now();
            lastServerContact = lastActivity;
            long periodSeconds = Math.max(5, newSession.idleTimeout().toSeconds() / 3);
            task = scheduler.scheduleWithFixedDelay(this::tick, periodSeconds, periodSeconds, TimeUnit.SECONDS);
        }
    }

    /**
     * @return the session in effect (the switched one, while switched), or null if none
     */
    public Session current() {
        synchronized (lock) {
            return session;
        }
    }

    /**
     * @return true while the SuperAdmin is acting as another user
     */
    public boolean isSwitched() {
        synchronized (lock) {
            return original != null;
        }
    }

    /**
     * @return the SuperAdmin's own session while switched, otherwise null
     */
    public Session original() {
        synchronized (lock) {
            return original;
        }
    }

    /**
     * Acts as another user. The current session is kept as the original.
     */
    public void startSwitched(Session switched) {
        synchronized (lock) {
            if (session == null || original != null) {
                return;
            }
            original = session;
            session = switched;
            lastServerContact = Instant.now();
            lastOriginalContact = lastServerContact;
            lastActivity = lastServerContact;
        }
    }

    /**
     * Ends the switched session and returns to the SuperAdmin's own. The server call is best effort.
     *
     * @return the SuperAdmin's session, or null if not switched
     */
    public Session exitSwitched() {
        Session ended;
        Session back;
        synchronized (lock) {
            if (original == null) {
                return null;
            }
            ended = session;
            back = original;
            session = original;
            original = null;
            lastServerContact = Instant.now();
        }
        api.logout(ended.token()).exceptionally(error -> null);
        return back;
    }

    /**
     * Records that the signed-in user has changed the password, so the must-change flag is cleared.
     */
    public void markPasswordChanged() {
        synchronized (lock) {
            if (session != null) {
                session = session.withPasswordChanged();
            }
        }
    }

    /**
     * Records that the signed-in user has a new username.
     */
    public void markUsernameChanged(String username) {
        synchronized (lock) {
            if (session != null) {
                session = session.withUsername(username);
            }
        }
    }

    /**
     * Records user activity. Cheap, safe to call from an input event handler.
     */
    public void touch() {
        synchronized (lock) {
            lastActivity = Instant.now();
        }
    }

    /**
     * Ends everything at the user's request. Returns without waiting for the server. The local
     * state is cleared at once; the server calls are best effort.
     */
    public void logout() {
        Session ended;
        Session originalEnded;
        synchronized (lock) {
            ended = session;
            originalEnded = original;
            clear();
        }
        revoke(ended);
        revoke(originalEnded);
    }

    /**
     * Like {@link #logout()} but waits (up to the given time) so the requests are sent before the
     * program exits.
     */
    public void logoutAndWait(Duration maxWait) {
        Session ended;
        Session originalEnded;
        synchronized (lock) {
            ended = session;
            originalEnded = original;
            clear();
        }
        for (Session s : new Session[]{ended, originalEnded}) {
            if (s != null) {
                try {
                    api.logout(s.token()).get(maxWait.toMillis(), TimeUnit.MILLISECONDS);
                } catch (Exception e) {
                    logger.getLogger().info("Logout on exit did not complete: " + e.getClass().getSimpleName());
                }
            }
        }
    }

    private void revoke(Session s) {
        if (s != null) {
            api.logout(s.token()).exceptionally(error -> {
                logger.getLogger().info("Logout request did not complete: " + error.getMessage());
                return null;
            });
        }
    }

    private void tick() {
        Session snapshot;
        Session originalSnapshot;
        Instant now = Instant.now();
        synchronized (lock) {
            if (session == null) {
                return;
            }
            snapshot = session;
            originalSnapshot = original;
            if (originalSnapshot != null && !now.isBefore(originalSnapshot.expiresAt())) {
                endAll(EndReason.EXPIRED);
                return;
            }
            if (Duration.between(lastActivity, now).compareTo(snapshot.idleTimeout()) >= 0) {
                // The user has been away for the whole idle period: end it, tell the server too.
                Session s = session;
                Session o = original;
                endAll(EndReason.IDLE);
                revoke(s);
                revoke(o);
                return;
            }
            if (!now.isBefore(snapshot.expiresAt())) {
                endCurrent(EndReason.EXPIRED);
                return;
            }
            if (Duration.between(lastServerContact, now).compareTo(snapshot.idleTimeout()) >= 0) {
                endCurrent(EndReason.CONNECTION_LOST);
                return;
            }
        }
        api.keepalive(snapshot.token()).whenComplete((keepalive, error) -> onKeepalive(snapshot, keepalive, error, false));
        if (originalSnapshot != null) {
            api.keepalive(originalSnapshot.token())
                    .whenComplete((keepalive, error) -> onKeepalive(originalSnapshot, keepalive, error, true));
        }
    }

    private void onKeepalive(Session sent, Keepalive keepalive, Throwable error, boolean forOriginal) {
        synchronized (lock) {
            Session target = forOriginal ? original : session;
            if (target == null || !target.token().equals(sent.token())) {
                return;
            }
            if (error == null) {
                if (forOriginal) {
                    original = original.refreshed(keepalive);
                    lastOriginalContact = Instant.now();
                } else {
                    session = session.refreshed(keepalive);
                    lastServerContact = Instant.now();
                }
                return;
            }
            Throwable cause = error.getCause() != null ? error.getCause() : error;
            if (cause instanceof ApiException api && api.kind() == ApiException.Kind.INVALID_SESSION) {
                if (forOriginal) {
                    endAll(EndReason.REVOKED);
                } else {
                    endCurrent(EndReason.REVOKED);
                }
            } else {
                logger.getLogger().warning("Keepalive failed: " + cause.getMessage());
            }
        }
    }

    /**
     * The effective session ended. While switched the SuperAdmin is put back, otherwise everything ends.
     */
    private void endCurrent(EndReason reason) {
        if (original != null) {
            session = original;
            original = null;
            lastServerContact = Instant.now();
            logger.getLogger().info("Switched session ended: " + reason);
            scheduler.execute(() -> onEnded.accept(EndReason.SWITCH_ENDED));
        } else {
            endAll(reason);
        }
    }

    private void endAll(EndReason reason) {
        clear();
        logger.getLogger().info("Session ended: " + reason);
        scheduler.execute(() -> onEnded.accept(reason));
    }

    private void clear() {
        session = null;
        original = null;
        lastActivity = null;
        lastServerContact = null;
        lastOriginalContact = null;
        cancelTask();
    }

    private void cancelTask() {
        if (task != null) {
            task.cancel(false);
            task = null;
        }
    }
}
