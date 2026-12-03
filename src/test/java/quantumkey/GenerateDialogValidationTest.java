package quantumkey;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class GenerateDialogValidationTest {
    @Test
    void blankUserIdRejected() {
        assertTrue(GenerateDialog.validate("  ", "pw".toCharArray(), "pw".toCharArray()).isPresent());
    }

    @Test
    void emptyPassphraseRejected() {
        assertTrue(GenerateDialog.validate("Alice", new char[0], new char[0]).isPresent());
    }

    @Test
    void mismatchedConfirmationRejected() {
        assertTrue(GenerateDialog.validate("Alice", "abc".toCharArray(), "abd".toCharArray()).isPresent());
    }

    @Test
    void validInputAccepted() {
        assertTrue(GenerateDialog.validate("Alice", "abc".toCharArray(), "abc".toCharArray()).isEmpty());
    }

    @Test
    void classicalChoiceNeedsWarningAndPqcDoesNot() {
        assertTrue(GenerateDialog.needsQuantumWarning(Algorithm.RSA_3072));
        assertTrue(GenerateDialog.needsQuantumWarning(Algorithm.ED25519_LEGACY_V4));
        assertFalse(GenerateDialog.needsQuantumWarning(Algorithm.MLDSA65_ED25519_MLKEM768_X25519));
    }
}
