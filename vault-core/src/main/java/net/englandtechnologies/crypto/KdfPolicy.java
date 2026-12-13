package net.englandtechnologies.crypto;

import java.util.Optional;
import java.util.Set;

/**
 * The least protection a client accepts for a password, whatever a server says.
 *
 * <p>{@link KdfParameters} only rejects values that are absurd (they cap the work a hostile server can demand). This is
 * the security floor on top of that. Without it a hijacked or malicious server could answer "prelogin" with the weakest
 * setting, the client would derive its key cheaply and send it, and the server could then guess the password offline at a
 * fraction of the intended cost. The same applies to the key that wraps a new vault key, and to a new password.</p>
 *
 * <p>Passes and memory are what make Argon2id expensive, so those are the floor. Lanes are not: fewer lanes is not
 * weaker. An unknown parameter-set version is refused, so a future change of algorithm is never run with old rules.</p>
 *
 * @param minIterations the fewest passes accepted
 * @param minMemoryKiB  the least memory accepted, in KiB
 * @param knownVersions the parameter-set versions this client can derive keys for
 */
public record KdfPolicy(int minIterations, int minMemoryKiB, Set<Integer> knownVersions) {

    /** What a production server uses by default: 3 passes and 64 MiB. */
    public static final KdfPolicy PRODUCTION = new KdfPolicy(3, 65536, Set.of(1));

    /** Only the hard bounds of {@link KdfParameters}. For tests and development servers with cheap settings. */
    public static final KdfPolicy PERMISSIVE = new KdfPolicy(KdfParameters.MIN_ITERATIONS, KdfParameters.MIN_MEMORY_KIB, Set.of(1));

    /** Why a setting was refused. */
    public enum Reason {
        /** Fewer passes or less memory than the floor. */
        BELOW_FLOOR,
        /** A parameter-set version this client does not know. */
        UNKNOWN_VERSION
    }

    public KdfPolicy {
        if (minIterations < KdfParameters.MIN_ITERATIONS || minIterations > KdfParameters.MAX_ITERATIONS) {
            throw new IllegalArgumentException("The smallest accepted number of passes is out of range.");
        }
        if (minMemoryKiB < KdfParameters.MIN_MEMORY_KIB || minMemoryKiB > KdfParameters.MAX_MEMORY_KIB) {
            throw new IllegalArgumentException("The smallest accepted memory is out of range.");
        }
        knownVersions = Set.copyOf(knownVersions);
    }

    /**
     * @return the reason the settings are not acceptable, or empty if they are
     */
    public Optional<Reason> violation(KdfParameters params, int version) {
        if (!knownVersions.contains(version)) {
            return Optional.of(Reason.UNKNOWN_VERSION);
        }
        if (params.iterations() < minIterations || params.memoryKiB() < minMemoryKiB) {
            return Optional.of(Reason.BELOW_FLOOR);
        }
        return Optional.empty();
    }

    /**
     * @return true if {@code offered} protects less than {@code reference}: fewer passes or less memory. More lanes or
     * fewer lanes alone is not a change in strength.
     */
    public static boolean isWeaker(KdfParameters offered, KdfParameters reference) {
        return offered.iterations() < reference.iterations() || offered.memoryKiB() < reference.memoryKiB();
    }
}
