package net.englandtechnologies.crypto;

/**
 * Argon2id cost parameters received from the server.
 *
 * <p>The limits are the ones in the login API contract. They stop a hostile or broken server
 * from making the client use absurd amounts of memory or time.</p>
 *
 * @param iterations  passes over memory, 1 to 20
 * @param memoryKiB   memory in KiB, 8192 to 524288
 * @param parallelism lanes, 1 to 16
 */
public record KdfParameters(int iterations, int memoryKiB, int parallelism) {

    public static final int MIN_ITERATIONS = 1;
    public static final int MAX_ITERATIONS = 20;
    public static final int MIN_MEMORY_KIB = 8192;
    public static final int MAX_MEMORY_KIB = 524288;
    public static final int MIN_PARALLELISM = 1;
    public static final int MAX_PARALLELISM = 16;

    public KdfParameters {
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException("Argon2 iterations out of range.");
        }
        if (memoryKiB < MIN_MEMORY_KIB || memoryKiB > MAX_MEMORY_KIB) {
            throw new IllegalArgumentException("Argon2 memory out of range.");
        }
        if (parallelism < MIN_PARALLELISM || parallelism > MAX_PARALLELISM) {
            throw new IllegalArgumentException("Argon2 parallelism out of range.");
        }
    }
}
