package net.englandtechnologies.vaultApp.vault;

import java.util.function.LongSupplier;

/**
 * Slows down repeated wrong unlock attempts. Unlocking is checked on this computer (the server never sees
 * the attempt), so this only stops someone sitting at an unlocked session from typing guesses quickly. The
 * first two failures cost nothing, then the wait doubles from 2 seconds up to a minute. A success resets it.
 */
public final class UnlockThrottle {

    private static final int FREE_FAILURES = 2;
    private static final long MAX_WAIT_SECONDS = 60;

    private final LongSupplier clockMillis;
    private int failures;
    private long blockedUntilMillis;

    public UnlockThrottle(LongSupplier clockMillis) {
        this.clockMillis = clockMillis;
    }

    public UnlockThrottle() {
        this(System::currentTimeMillis);
    }

    /**
     * @return seconds to wait before the next attempt is allowed, or 0
     */
    public synchronized long waitSeconds() {
        long left = blockedUntilMillis - clockMillis.getAsLong();
        return left <= 0 ? 0 : (left + 999) / 1000;
    }

    public synchronized void failed() {
        failures++;
        if (failures > FREE_FAILURES) {
            int doublings = Math.min(failures - FREE_FAILURES, 6);
            long seconds = Math.min(MAX_WAIT_SECONDS, 1L << doublings);
            blockedUntilMillis = clockMillis.getAsLong() + seconds * 1000;
        }
    }

    public synchronized void succeeded() {
        failures = 0;
        blockedUntilMillis = 0;
    }
}
