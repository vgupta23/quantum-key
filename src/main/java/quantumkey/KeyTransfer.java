package quantumkey;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyReader;

/** Import key files into a keyring and export public keys for sharing. */
public final class KeyTransfer {
    private KeyTransfer() {}

    /** @return number of keys/certificates imported */
    public static int importFile(KeyringStore store, Path file) throws IOException {
        byte[] data = Files.readAllBytes(file);
        List<OpenPGPCertificate> items;
        try {
            items = new OpenPGPKeyReader().parseKeysOrCertificates(data);
        } catch (IOException | RuntimeException e) {
            throw new IOException("Could not read " + file.getFileName() + " as OpenPGP keys: " + e.getMessage(), e);
        }
        if (items == null || items.isEmpty()) {
            throw new IOException("No OpenPGP keys found in " + file.getFileName());
        }
        for (OpenPGPCertificate item : items) {
            if (item instanceof OpenPGPKey key) store.addKey(key);
            else store.addCertificate(item);
        }
        return items.size();
    }

    /** Writes the selected public certificates, ASCII-armored, to {@code target}. Never writes secret material. */
    public static void exportPublic(KeyringStore store, Collection<String> fingerprints, Path target)
            throws IOException {
        if (fingerprints == null || fingerprints.isEmpty()) {
            throw new IllegalArgumentException("Select at least one key to export");
        }
        StringBuilder sb = new StringBuilder();
        List<OpenPGPCertificate> certs = store.certificates();
        for (String wanted : fingerprints) {
            String w = wanted.toUpperCase(Locale.ROOT);
            OpenPGPCertificate match = certs.stream()
                    .filter(c -> KeyringStore.fingerprint(c).equals(w))
                    .findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("No public key with fingerprint " + wanted));
            sb.append(match.toAsciiArmoredString()).append('\n');
        }
        Files.write(target, sb.toString().getBytes(StandardCharsets.US_ASCII));
    }
}
