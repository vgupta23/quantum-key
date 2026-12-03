package quantumkey;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyReader;
import org.bouncycastle.util.encoders.Hex;

/**
 * Reads and writes the two keyring files: {@code secring.skr} (secret keys) and
 * {@code pubring.pkr} (public certificates). Both are plain concatenated binary OpenPGP
 * transferable keys. Items are de-duplicated by primary key fingerprint.
 */
public final class KeyringStore {
    public static final String SECRING = "secring.skr";
    public static final String PUBRING = "pubring.pkr";

    private final Path dir;

    public KeyringStore(Path dir) throws IOException {
        this.dir = dir;
        Files.createDirectories(dir);
    }

    public Path dir() { return dir; }
    public Path secring() { return dir.resolve(SECRING); }
    public Path pubring() { return dir.resolve(PUBRING); }

    public synchronized List<KeyRow> list() throws IOException {
        List<KeyRow> rows = new ArrayList<>();
        for (OpenPGPKey k : readSecrets().values()) rows.add(row("SEC", k));
        for (OpenPGPCertificate c : readCertificates().values()) rows.add(row("PUB", c));
        return rows;
    }

    public synchronized List<OpenPGPCertificate> certificates() throws IOException {
        return new ArrayList<>(readCertificates().values());
    }

    /** Stores the secret key in secring.skr and its certificate in pubring.pkr. */
    public synchronized void addKey(OpenPGPKey key) throws IOException {
        Map<String, OpenPGPKey> secrets = readSecrets();
        Map<String, OpenPGPCertificate> certs = readCertificates();
        String fp = fingerprint(key);
        secrets.put(fp, key);
        mergeCertificate(certs, key.toCertificate());
        write(secring(), secrets.values());
        write(pubring(), certs.values());
    }

    public synchronized void addCertificate(OpenPGPCertificate cert) throws IOException {
        Map<String, OpenPGPCertificate> certs = readCertificates();
        mergeCertificate(certs, cert);
        write(pubring(), certs.values());
    }

    // ---- internals ----

    private static void mergeCertificate(Map<String, OpenPGPCertificate> certs, OpenPGPCertificate cert) {
        String fp = fingerprint(cert);
        OpenPGPCertificate existing = certs.get(fp);
        if (existing != null) {
            try {
                PGPPublicKeyRing joined = PGPPublicKeyRing.join(
                        existing.getPGPPublicKeyRing(), cert.getPGPPublicKeyRing());
                cert = new OpenPGPCertificate(joined);
            } catch (Exception ignored) {
                // keep the newly supplied copy
            }
        }
        certs.put(fp, cert);
    }

    private Map<String, OpenPGPKey> readSecrets() throws IOException {
        Map<String, OpenPGPKey> out = new LinkedHashMap<>();
        byte[] data = readFile(secring());
        if (data.length == 0) return out;
        List<OpenPGPKey> keys;
        try {
            keys = new OpenPGPKeyReader().parseKeys(data);
        } catch (IOException | RuntimeException e) {
            throw new IOException(SECRING + " is corrupt or not an OpenPGP keyring: " + e.getMessage(), e);
        }
        if (keys.isEmpty()) throw new IOException(SECRING + " contains no readable keys");
        for (OpenPGPKey k : keys) out.put(fingerprint(k), k);
        return out;
    }

    private Map<String, OpenPGPCertificate> readCertificates() throws IOException {
        Map<String, OpenPGPCertificate> out = new LinkedHashMap<>();
        byte[] data = readFile(pubring());
        if (data.length == 0) return out;
        List<OpenPGPCertificate> certs;
        try {
            certs = new OpenPGPKeyReader().parseCertificates(data);
        } catch (IOException | RuntimeException e) {
            throw new IOException(PUBRING + " is corrupt or not an OpenPGP keyring: " + e.getMessage(), e);
        }
        if (certs.isEmpty()) throw new IOException(PUBRING + " contains no readable keys");
        for (OpenPGPCertificate c : certs) mergeCertificate(out, c);
        return out;
    }

    private static byte[] readFile(Path p) throws IOException {
        return Files.exists(p) ? Files.readAllBytes(p) : new byte[0];
    }

    private void write(Path target, Iterable<? extends OpenPGPCertificate> items) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        for (OpenPGPCertificate item : items) buf.write(item.getEncoded());
        Path tmp = target.resolveSibling(target.getFileName() + ".tmp");
        Files.write(tmp, buf.toByteArray());
        try {
            Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // non-POSIX filesystem
        }
        try {
            Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    static String fingerprint(OpenPGPCertificate c) {
        return Hex.toHexString(c.getFingerprint()).toUpperCase();
    }

    /**
     * Key expiry as stated by the primary key's own signatures (Bouncy Castle writes it on the
     * direct-key signature, which PGPPublicKey.getValidSeconds() ignores). The newest self-signature
     * that carries a key-expiration subpacket wins; direct-key signatures take precedence over
     * user-ID certifications created at the same moment. Returns null for "never expires".
     */
    static Date expiry(PGPPublicKey pk) {
        PGPSignature best = null;
        java.util.Iterator<PGPSignature> it = pk.getSignatures();
        while (it.hasNext()) {
            PGPSignature sig = it.next();
            int type = sig.getSignatureType();
            boolean selfSig = type == PGPSignature.DIRECT_KEY
                    || (type >= PGPSignature.DEFAULT_CERTIFICATION && type <= PGPSignature.POSITIVE_CERTIFICATION);
            if (!selfSig || sig.getHashedSubPackets() == null || sig.getKeyID() != pk.getKeyID()) continue;
            if (!sig.getHashedSubPackets().hasSubpacket(
                    org.bouncycastle.bcpg.SignatureSubpacketTags.KEY_EXPIRE_TIME)) continue;
            if (best == null || sig.getCreationTime().after(best.getCreationTime())
                    || (sig.getCreationTime().equals(best.getCreationTime()) && type == PGPSignature.DIRECT_KEY)) {
                best = sig;
            }
        }
        if (best == null) return null;
        long secs = best.getHashedSubPackets().getKeyExpirationTime();
        return secs > 0 ? new Date(pk.getCreationTime().getTime() + secs * 1000L) : null;
    }

    private static KeyRow row(String type, OpenPGPCertificate c) {
        PGPPublicKey pk = c.getPrimaryKey().getPGPPublicKey();
        Date created = pk.getCreationTime();
        Date expires = expiry(pk);
        String uid = c.getPrimaryUserId() != null ? c.getPrimaryUserId().getUserId() : "";
        if (uid == null) uid = "";
        return new KeyRow(type, uid, String.format("%016X", pk.getKeyID()),
                Algorithm.describeAlgorithm(pk), c.getPrimaryKey().getVersion(), created, expires,
                fingerprint(c), Algorithm.isQuantumResilient(pk));
    }
}
