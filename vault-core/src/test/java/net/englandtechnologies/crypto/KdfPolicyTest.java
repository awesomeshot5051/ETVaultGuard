package net.englandtechnologies.crypto;

import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The floor under which the client never derives a key, whatever a server asks.
 */
class KdfPolicyTest {

    private static Optional<KdfPolicy.Reason> check(int iterations, int memoryKiB, int lanes, int version) {
        return KdfPolicy.PRODUCTION.violation(new KdfParameters(iterations, memoryKiB, lanes), version);
    }

    @Test
    void theProductionFloorIsWhatAProductionServerUses() {
        assertEquals(3, KdfPolicy.PRODUCTION.minIterations());
        assertEquals(65536, KdfPolicy.PRODUCTION.minMemoryKiB());
        assertTrue(check(3, 65536, 4, 1).isEmpty(), "the server's own defaults pass");
    }

    @Test
    void fewerPassesOrLessMemoryIsBelowTheFloor() {
        assertEquals(Optional.of(KdfPolicy.Reason.BELOW_FLOOR), check(2, 65536, 4, 1));
        assertEquals(Optional.of(KdfPolicy.Reason.BELOW_FLOOR), check(3, 65535, 4, 1));
        assertEquals(Optional.of(KdfPolicy.Reason.BELOW_FLOOR), check(1, 8192, 1, 1), "the old minimum");
    }

    @Test
    void strongerSettingsAreFine() {
        assertTrue(check(4, 65536, 1, 1).isEmpty());
        assertTrue(check(3, 131072, 4, 1).isEmpty());
        assertTrue(check(20, 524288, 16, 1).isEmpty());
    }

    @Test
    void lanesAreNotPartOfTheFloor() {
        assertTrue(check(3, 65536, 1, 1).isEmpty());
        assertTrue(check(3, 65536, 16, 1).isEmpty());
    }

    @Test
    void anUnknownVersionIsRefusedWhateverTheNumbers() {
        assertEquals(Optional.of(KdfPolicy.Reason.UNKNOWN_VERSION), check(10, 262144, 4, 2));
        assertEquals(Optional.of(KdfPolicy.Reason.UNKNOWN_VERSION), check(10, 262144, 4, 0));
    }

    @Test
    void weakerMeansFewerPassesOrLessMemoryAndNothingElse() {
        KdfParameters pinned = new KdfParameters(3, 65536, 4);
        assertTrue(KdfPolicy.isWeaker(new KdfParameters(2, 65536, 4), pinned));
        assertTrue(KdfPolicy.isWeaker(new KdfParameters(3, 32768, 4), pinned));
        assertTrue(KdfPolicy.isWeaker(new KdfParameters(1, 8192, 1), pinned));
        assertFalse(KdfPolicy.isWeaker(pinned, pinned));
        assertFalse(KdfPolicy.isWeaker(new KdfParameters(3, 65536, 1), pinned), "fewer lanes is not weaker");
        assertFalse(KdfPolicy.isWeaker(new KdfParameters(4, 131072, 2), pinned));
        assertFalse(KdfPolicy.isWeaker(new KdfParameters(4, 65536, 4), pinned), "more passes is stronger even with the same memory");
    }

    @Test
    void thePermissiveFloorOnlyKeepsTheHardBounds() {
        assertTrue(KdfPolicy.PERMISSIVE.violation(new KdfParameters(1, 8192, 1), 1).isEmpty());
        assertEquals(Optional.of(KdfPolicy.Reason.UNKNOWN_VERSION), KdfPolicy.PERMISSIVE.violation(new KdfParameters(1, 8192, 1), 7));
    }

    @Test
    void aFloorOutsideTheHardBoundsCannotBeBuilt() {
        assertThrows(IllegalArgumentException.class, () -> new KdfPolicy(0, 65536, Set.of(1)));
        assertThrows(IllegalArgumentException.class, () -> new KdfPolicy(3, 4096, Set.of(1)));
        assertThrows(IllegalArgumentException.class, () -> new KdfPolicy(21, 65536, Set.of(1)));
        assertThrows(IllegalArgumentException.class, () -> new KdfPolicy(3, 1_000_000, Set.of(1)));
    }

    @Test
    void theHardBoundsStillCapTheWorkAServerCanDemand() {
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(1000, 8192, 1));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(3, 100_000_000, 1));
    }
}
