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
 * Interoperability check against a locally installed GnuPG. Skipped when gpg is not on PATH.
 * Writes a human-readable report to target/gpg-interop-report.txt. Only classical keys are
 * asserted; post-quantum results are recorded because support depends on the GnuPG version.
 */
class GpgInteropTest {
    private static final char[] PASS = "pw-123456".toCharArray();

    record Result(int exit, String out) {}

    private static Result run(Path home, String... args) throws Exception {
        List<String> cmd = new ArrayList<>(List.of("gpg", "--homedir", home.toString(), "--batch", "--yes",
                "--pinentry-mode", "loopback", "--passphrase", new String(PASS)));
        cmd.addAll(List.of(args));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        assertTrue(p.waitFor(60, TimeUnit.SECONDS));
        return new Result(p.exitValue(), out.trim());
    }

    @Test
    void gpgImportsOurPublicAndSecretKeys(@TempDir Path tmp) throws Exception {
        Result version;
        try {
            version = run(Files.createTempDirectory(Path.of("/tmp"), "qkv"), "--version");
        } catch (java.io.IOException e) {
            assumeTrue(false, "gpg not installed");
            return;
        }
        StringBuilder report = new StringBuilder("gpg: " + version.out.lines().findFirst().orElse("?") + "\n\n");
        for (Algorithm alg : Algorithm.values()) {
            Path ring = Files.createDirectories(tmp.resolve("ring-" + alg.name()));
            KeyringStore store = new KeyringStore(ring);
            OpenPGPKey key = KeyGenerator.generate(alg, "Interop " + alg.name() + " <t@example.org>", PASS);
            store.addKey(key);
            String fp = Hex.toHexString(key.getFingerprint()).toUpperCase();
            Path asc = tmp.resolve(alg.name() + ".asc");
            KeyTransfer.exportPublic(store, List.of(fp), asc);

            // gpg-agent sockets live in the homedir; unix socket paths are limited to ~104 chars on macOS
            Path home = Files.createTempDirectory(Path.of("/tmp"), "qkg");
            Files.setPosixFilePermissions(home, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
            Result pub = run(home, "--import", asc.toString());
            Result sec = run(home, "--import", store.secring().toString());
            Result list = run(home, "--list-keys", "--with-colons");
            boolean listed = list.out.contains(fp.substring(fp.length() - 16)) || list.out.contains(fp);
            report.append(String.format("%-36s %-22s public-import=%s listed=%s secret-import=%s%n",
                    alg.name(), alg.quantumResilient() ? "PQC" : "classical",
                    pub.exit == 0 ? "OK" : "FAIL(" + pub.exit + ")", listed,
                    sec.exit == 0 ? "OK" : "FAIL(" + sec.exit + ")"));
            if (pub.exit != 0) report.append("    public: ").append(firstLines(pub.out)).append('\n');
            if (sec.exit != 0) report.append("    secret: ").append(firstLines(sec.out)).append('\n');

            String signNote = "";
            if (alg == Algorithm.ED25519_LEGACY_V4 || alg == Algorithm.RSA_3072 || alg == Algorithm.RSA_4096) {
                Path msg = Files.writeString(tmp.resolve("msg-" + alg.name() + ".txt"), "hello\n");
                Path sig = tmp.resolve("msg-" + alg.name() + ".sig");
                Result sign = run(home, "--local-user", fp, "--detach-sign", "--output", sig.toString(), msg.toString());
                Result verify = run(home, "--verify", sig.toString(), msg.toString());
                signNote = " sign=" + (sign.exit == 0 ? "OK" : "FAIL") + " verify=" + (verify.exit == 0 ? "OK" : "FAIL");
                assertEquals(0, sign.exit, "gpg sign with " + alg + ": " + sign.out);
                assertEquals(0, verify.exit, "gpg verify " + alg + ": " + verify.out);
            }
            report.append("    gpg sign/verify with our secret key:").append(signNote.isEmpty() ? " n/a" : signNote).append('\n');
            new ProcessBuilder("gpgconf", "--homedir", home.toString(), "--kill", "gpg-agent").start().waitFor();
            deleteTree(home);

            if (alg == Algorithm.ED25519_LEGACY_V4 || alg == Algorithm.RSA_3072) {
                assertEquals(0, pub.exit, "gpg should import classical public key " + alg + ": " + pub.out);
                assertTrue(listed, alg + " should be listed by gpg");
                assertEquals(0, sec.exit, "gpg should import classical secret keyring " + alg + ": " + sec.out);
            }
        }
        Files.createDirectories(Path.of("target"));
        Files.writeString(Path.of("target/gpg-interop-report.txt"), report.toString());
        System.out.println(report);
    }

    private static void deleteTree(Path p) throws java.io.IOException {
        try (var w = Files.walk(p)) {
            w.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
        }
    }

    private static String firstLines(String s) {
        return String.join(" | ", s.lines().limit(3).toList());
    }
}
