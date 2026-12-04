package net.englandtechnologies.crypto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * A hostile or broken server must not be able to make the client do absurd work, so parameters
 * outside the contract's limits are refused.
 */
class KdfParametersTest {

    @Test
    void acceptsTheLimits() {
        assertDoesNotThrow(() -> new KdfParameters(1, 8192, 1));
        assertDoesNotThrow(() -> new KdfParameters(20, 524288, 16));
        assertDoesNotThrow(() -> new KdfParameters(3, 65536, 4));
    }

    @Test
    void rejectsIterationsOutsideRange() {
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(0, 65536, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(21, 65536, 4));
    }

    @Test
    void rejectsMemoryOutsideRange() {
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(3, 8191, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(3, 524289, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(3, Integer.MAX_VALUE, 4));
    }

    @Test
    void rejectsParallelismOutsideRange() {
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(3, 65536, 0));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(3, 65536, 17));
    }
}
