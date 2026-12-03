package quantumkey;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class KeyringStoreTest {
    private static final char[] PASS = "pw-123456".toCharArray();

    private static OpenPGPKey pqcKey(String uid) throws Exception {
        return KeyGenerator.generate(Algorithm.MLDSA65_ED25519_MLKEM768_X25519, uid, PASS);
    }

    @Test
    void emptyDirListsNothing(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir.resolve("new-folder"));
        assertTrue(store.list().isEmpty());
        assertTrue(Files.isDirectory(dir.resolve("new-folder")));
    }

    @Test
    void addKeyWritesBothFiles(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir);
        OpenPGPKey key = pqcKey("Alice");
        store.addKey(key);
        assertTrue(Files.size(store.secring()) > 0);
        assertTrue(Files.size(store.pubring()) > 0);
        assertEquals("secring.skr", store.secring().getFileName().toString());
        assertEquals("pubring.pkr", store.pubring().getFileName().toString());

        List<KeyRow> rows = store.list();
        assertEquals(2, rows.size());
        String fp = Hex.toHexString(key.getFingerprint()).toUpperCase();
        for (KeyRow r : rows) {
            assertEquals(fp, r.fingerprint());
            assertEquals("Alice", r.userId());
            assertTrue(r.quantumResilient());
            assertEquals(6, r.version());
            assertEquals("ML-DSA-65+Ed25519", r.algorithm());
        }
        assertEquals(List.of("SEC", "PUB"), rows.stream().map(KeyRow::type).toList());
    }

    @Test
    void addingSameKeyTwiceDoesNotDuplicate(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir);
        OpenPGPKey key = pqcKey("Alice");
        store.addKey(key);
        store.addKey(key);
        assertEquals(2, store.list().size());
    }

    @Test
    void addCertificateWhenSecretAlreadyHeldDoesNotDuplicate(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir);
        OpenPGPKey key = pqcKey("Alice");
        store.addKey(key);
        store.addCertificate(key.toCertificate());
        assertEquals(2, store.list().size());
    }

    @Test
    void expiryFromKeySignaturesIsReported(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir);
        for (Algorithm alg : new Algorithm[] {Algorithm.MLDSA65_ED25519_MLKEM768_X25519, Algorithm.ED25519_LEGACY_V4}) {
            store.addKey(KeyGenerator.generate(alg, "Expiry " + alg, PASS));
        }
        for (KeyRow r : store.list()) {
            assertNotNull(r.expires(), "Sequoia reports a 5-year expiry for " + r.userId());
            assertTrue(r.expires().after(r.created()));
        }
    }

    @Test
    void classicalKeyIsFlaggedNotQuantumResilient(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir);
        store.addKey(KeyGenerator.generate(Algorithm.ED25519_X25519, "Carol", PASS));
        assertTrue(store.list().stream().noneMatch(KeyRow::quantumResilient));
    }

    @Test
    void corruptSecringThrowsIOExceptionAndLeavesFilesUnchanged(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir);
        byte[] garbage = "this is not a keyring".getBytes();
        Files.write(store.secring(), garbage);
        IOException e = assertThrows(IOException.class, store::list);
        assertTrue(e.getMessage().contains("secring.skr"), e.getMessage());
        assertThrows(IOException.class, () -> store.addKey(pqcKey("Alice")));
        assertArrayEquals(garbage, Files.readAllBytes(store.secring()));
    }

    @Test
    void survivesReopen(@TempDir Path dir) throws Exception {
        new KeyringStore(dir).addKey(pqcKey("Alice"));
        assertEquals(2, new KeyringStore(dir).list().size());
    }
}
