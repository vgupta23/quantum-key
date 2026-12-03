package quantumkey;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Interoperability check against Sequoia-PGP's {@code sq}. Skipped when sq is not on PATH.
 * For every algorithm: sq must read the exported certificate, import our secring.skr, sign
 * with the passphrase-protected secret key, and verify the signature against the exported
 * public key. Writes target/sequoia-interop-report.txt.
 */
class SequoiaInteropTest {
    private static final char[] PASS = "pw-123456".toCharArray();

    record Result(int exit, String out) {}

    private static Result sq(Path home, String... args) throws Exception {
        List<String> cmd = new ArrayList<>(List.of("sq", "--home", home.toString()));
        cmd.addAll(List.of(args));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        assertTrue(p.waitFor(120, TimeUnit.SECONDS));
        return new Result(p.exitValue(), out.trim());
    }

    @Test
    void sequoiaReadsSignsAndVerifiesWithOurKeys(@TempDir Path tmp) throws Exception {
        Result version;
        try {
            version = sq(Files.createDirectories(tmp.resolve("v")), "version");
        } catch (java.io.IOException e) {
            assumeTrue(false, "sq not installed");
            return;
        }
        StringBuilder report = new StringBuilder("sq: " + version.out.lines().findFirst().orElse("?") + "\n\n");
        Path pwFile = Files.writeString(tmp.resolve("pw.txt"), new String(PASS));
        Path msg = Files.writeString(tmp.resolve("msg.txt"), "hello\n");
        List<String> failures = new ArrayList<>();

        for (Algorithm alg : Algorithm.values()) {
            KeyringStore store = new KeyringStore(tmp.resolve("ring-" + alg.name()));
            OpenPGPKey key = KeyGenerator.generate(alg, "Interop <t@example.org>", PASS);
            store.addKey(key);
            String fp = Hex.toHexString(key.getFingerprint());
            Path asc = tmp.resolve(alg.name() + ".asc");
            KeyTransfer.exportPublic(store, List.of(fp), asc);

            Path home = tmp.resolve("home-" + alg.name());
            Result inspect = sq(home, "inspect", asc.toString());
            Result imp = sq(home, "key", "import", store.secring().toString());
            Path sig = tmp.resolve(alg.name() + ".sig");
            Result sign = sq(home, "sign", "--signer", fp, "--password-file", pwFile.toString(),
                    "--binary", "--signature-file", sig.toString(), msg.toString());
            Result verify = sq(home, "verify", "--signer-file", asc.toString(),
                    "--signature-file", sig.toString(), msg.toString());
            boolean ok = inspect.exit == 0 && imp.exit == 0 && sign.exit == 0 && verify.exit == 0;
            report.append(String.format("%-36s %-10s inspect=%s import-secret=%s sign=%s verify=%s%n",
                    alg.name(), alg.quantumResilient() ? "PQC" : "classical",
                    flag(inspect), flag(imp), flag(sign), flag(verify)));
            if (!ok) failures.add(alg + ": " + inspect.out + " / " + imp.out + " / " + sign.out + " / " + verify.out);
        }
        Files.createDirectories(Path.of("target"));
        Files.writeString(Path.of("target/sequoia-interop-report.txt"), report.toString());
        System.out.println(report);
        assertTrue(failures.isEmpty(), String.join("\n", failures));
    }

    private static String flag(Result r) {
        return r.exit == 0 ? "OK" : "FAIL";
    }
}
