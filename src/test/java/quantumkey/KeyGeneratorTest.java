package quantumkey;

import static org.junit.jupiter.api.Assertions.*;

import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyReader;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.Test;

class KeyGeneratorTest {
    private static final char[] PASS = "correct horse".toCharArray();

    @ParameterizedTest
    @EnumSource(Algorithm.class)
    void generatesKeyForEveryAlgorithm(Algorithm alg) throws Exception {
        OpenPGPKey key = KeyGenerator.generate(alg, "Alice <alice@example.org>", PASS);
        assertNotNull(key);
        assertEquals("Alice <alice@example.org>", key.getPrimaryUserId().getUserId());
        assertEquals(alg.quantumResilient(),
                Algorithm.isQuantumResilient(key.getPrimaryKey().getPGPPublicKey()), alg.name());
        // primary (certify) + signing subkey + encryption subkey
        assertTrue(key.getKeys().size() >= 3, alg + " should have signing and encryption subkeys");
        if (alg.quantumResilient()) assertEquals(6, key.getPrimaryKey().getVersion());
        if (alg == Algorithm.ED25519_LEGACY_V4) {
            assertEquals(4, key.getPrimaryKey().getVersion());
            assertEquals(org.bouncycastle.bcpg.PublicKeyAlgorithmTags.EDDSA_LEGACY,
                    key.getPrimaryKey().getPGPPublicKey().getAlgorithm());
        }
    }

    @ParameterizedTest
    @EnumSource(value = Algorithm.class, names = {"MLDSA65_ED25519_MLKEM768_X25519", "ED25519_X25519"})
    void secretKeyIsPassphraseProtectedAndRoundTrips(Algorithm alg) throws Exception {
        OpenPGPKey key = KeyGenerator.generate(alg, "Bob", PASS);
        OpenPGPKey parsed = new OpenPGPKeyReader().parseKey(key.getEncoded());
        assertArrayEquals(key.getFingerprint(), parsed.getFingerprint());
        assertTrue(parsed.getPrimarySecretKey().isLocked());
        assertFalse(parsed.getPrimarySecretKey().isPassphraseCorrect("wrong".toCharArray()));
        assertTrue(parsed.getPrimarySecretKey().isPassphraseCorrect(PASS));
    }

    @Test
    void doesNotWipeCallersPassphrase() throws Exception {
        char[] mine = "keep-me".toCharArray();
        KeyGenerator.generate(Algorithm.ED25519_X25519, "Bob", mine);
        assertArrayEquals("keep-me".toCharArray(), mine);
    }

    @Test
    void rejectsBlankUserIdOrEmptyPassphrase() {
        assertThrows(IllegalArgumentException.class,
                () -> KeyGenerator.generate(Algorithm.ED25519_X25519, "  ", PASS));
        assertThrows(IllegalArgumentException.class,
                () -> KeyGenerator.generate(Algorithm.ED25519_X25519, "Bob", new char[0]));
        assertThrows(IllegalArgumentException.class,
                () -> KeyGenerator.generate(Algorithm.ED25519_X25519, "Bob", null));
    }
}
