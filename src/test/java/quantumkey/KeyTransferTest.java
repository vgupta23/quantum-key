package quantumkey;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyReader;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class KeyTransferTest {
    private static final char[] PASS = "pw-123456".toCharArray();

    private static OpenPGPKey pqc(String uid) throws Exception {
        return KeyGenerator.generate(Algorithm.MLDSA65_ED25519_MLKEM768_X25519, uid, PASS);
    }

    private static String fp(OpenPGPCertificate c) {
        return Hex.toHexString(c.getFingerprint()).toUpperCase();
    }

    @Test
    void exportContainsArmorHeaderAndNoSecretMaterial(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir.resolve("ring"));
        OpenPGPKey key = pqc("Alice");
        store.addKey(key);
        Path out = dir.resolve("alice.asc");
        KeyTransfer.exportPublic(store, List.of(fp(key)), out);

        String text = Files.readString(out, StandardCharsets.US_ASCII);
        assertTrue(text.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        assertFalse(text.contains("PRIVATE KEY BLOCK"));
        assertThrows(Exception.class, () -> new OpenPGPKeyReader().parseKey(text));
        assertEquals(fp(key), fp(new OpenPGPKeyReader().parseCertificate(text)));
    }

    @Test
    void exportThenImportIntoFreshStoreRestoresPublicRow(@TempDir Path dir) throws Exception {
        KeyringStore a = new KeyringStore(dir.resolve("a"));
        OpenPGPKey key = pqc("Alice");
        a.addKey(key);
        Path out = dir.resolve("alice.asc");
        KeyTransfer.exportPublic(a, List.of(fp(key)), out);

        KeyringStore b = new KeyringStore(dir.resolve("b"));
        assertEquals(1, KeyTransfer.importFile(b, out));
        List<KeyRow> rows = b.list();
        assertEquals(1, rows.size());
        assertEquals("PUB", rows.get(0).type());
        assertEquals(fp(key), rows.get(0).fingerprint());
        assertTrue(rows.get(0).quantumResilient());
    }

    @Test
    void importsBinaryAndArmoredFiles(@TempDir Path dir) throws Exception {
        OpenPGPKey key = pqc("Alice");
        Path bin = dir.resolve("k.pgp");
        Files.write(bin, key.toCertificate().getEncoded());
        Path asc = dir.resolve("k.asc");
        Files.writeString(asc, key.toCertificate().toAsciiArmoredString());
        KeyringStore s1 = new KeyringStore(dir.resolve("s1"));
        KeyringStore s2 = new KeyringStore(dir.resolve("s2"));
        assertEquals(1, KeyTransfer.importFile(s1, bin));
        assertEquals(1, KeyTransfer.importFile(s2, asc));
    }

    @Test
    void importsMultipleKeysFromOneFile(@TempDir Path dir) throws Exception {
        OpenPGPKey a = pqc("Alice");
        OpenPGPKey b = KeyGenerator.generate(Algorithm.ED25519_X25519, "Bob", PASS);
        Path f = dir.resolve("two.pgp");
        Files.write(f, concat(a.toCertificate().getEncoded(), b.toCertificate().getEncoded()));
        KeyringStore store = new KeyringStore(dir.resolve("s"));
        assertEquals(2, KeyTransfer.importFile(store, f));
        assertEquals(2, store.list().size());
    }

    @Test
    void importingTextFileThrowsNoKeysFound(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("notes.txt");
        Files.writeString(f, "hello, this is not a key\n");
        KeyringStore store = new KeyringStore(dir.resolve("s"));
        IOException e = assertThrows(IOException.class, () -> KeyTransfer.importFile(store, f));
        assertTrue(e.getMessage().contains("No OpenPGP keys found"), e.getMessage());
        assertTrue(store.list().isEmpty());
    }

    @Test
    void importingTruncatedKeyLeavesRingUntouched(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir.resolve("s"));
        store.addKey(pqc("Alice"));
        byte[] before = Files.readAllBytes(store.pubring());
        byte[] enc = pqc("Bob").toCertificate().getEncoded();
        Path f = dir.resolve("trunc.pgp");
        Files.write(f, java.util.Arrays.copyOf(enc, enc.length / 2));
        assertThrows(IOException.class, () -> KeyTransfer.importFile(store, f));
        assertArrayEquals(before, Files.readAllBytes(store.pubring()));
    }

    @Test
    void importingSecretKeyFileFillsBothRings(@TempDir Path dir) throws Exception {
        OpenPGPKey key = pqc("Alice");
        Path f = dir.resolve("secret.pgp");
        Files.write(f, key.getEncoded());
        KeyringStore store = new KeyringStore(dir.resolve("s"));
        assertEquals(1, KeyTransfer.importFile(store, f));
        assertEquals(List.of("SEC", "PUB"), store.list().stream().map(KeyRow::type).toList());
    }

    @Test
    void exportRejectsEmptyOrUnknownSelection(@TempDir Path dir) throws Exception {
        KeyringStore store = new KeyringStore(dir.resolve("s"));
        store.addKey(pqc("Alice"));
        Path out = dir.resolve("x.asc");
        assertThrows(IllegalArgumentException.class, () -> KeyTransfer.exportPublic(store, List.of(), out));
        assertThrows(IllegalArgumentException.class, () -> KeyTransfer.exportPublic(store, List.of("DEADBEEF"), out));
        assertFalse(Files.exists(out));
    }

    private static byte[] concat(byte[] x, byte[] y) {
        byte[] r = java.util.Arrays.copyOf(x, x.length + y.length);
        System.arraycopy(y, 0, r, x.length, y.length);
        return r;
    }
}
