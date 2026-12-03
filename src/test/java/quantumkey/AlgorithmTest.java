package quantumkey;

import static org.junit.jupiter.api.Assertions.*;

import java.util.EnumSet;
import java.util.HashSet;
import java.util.Set;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.junit.jupiter.api.Test;

class AlgorithmTest {
    private static final EnumSet<Algorithm> PQC = EnumSet.of(
            Algorithm.MLDSA65_ED25519_MLKEM768_X25519,
            Algorithm.MLDSA87_ED448_MLKEM1024_X448,
            Algorithm.SLHDSA_128S_MLKEM768_X25519,
            Algorithm.SLHDSA_128F_MLKEM768_X25519,
            Algorithm.SLHDSA_256S_MLKEM1024_X448);

    @Test
    void pqcAlgorithmsAreQuantumResilient() {
        for (Algorithm a : PQC) assertTrue(a.quantumResilient(), a.name());
    }

    @Test
    void classicalAlgorithmsAreNot() {
        for (Algorithm a : EnumSet.complementOf(PQC)) assertFalse(a.quantumResilient(), a.name());
    }

    @Test
    void displayNamesAreUniqueAndNonEmpty() {
        Set<String> seen = new HashSet<>();
        for (Algorithm a : Algorithm.values()) {
            assertFalse(a.displayName().isBlank());
            assertTrue(seen.add(a.displayName()), "duplicate " + a.displayName());
        }
    }

    @Test
    void classifiesPublicKeyAlgorithmTags() {
        assertTrue(Algorithm.isQuantumResilientTag(PublicKeyAlgorithmTags.MLDSA65_Ed25519));
        assertTrue(Algorithm.isQuantumResilientTag(PublicKeyAlgorithmTags.MLKEM768_X25519));
        assertTrue(Algorithm.isQuantumResilientTag(PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s));
        assertFalse(Algorithm.isQuantumResilientTag(PublicKeyAlgorithmTags.RSA_GENERAL));
        assertFalse(Algorithm.isQuantumResilientTag(PublicKeyAlgorithmTags.EDDSA_LEGACY));
    }
}
