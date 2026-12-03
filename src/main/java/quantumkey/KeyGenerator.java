package quantumkey;

import java.util.Date;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyGenerator;

/** Generates passphrase-protected OpenPGP keys with Bouncy Castle. */
public final class KeyGenerator {
    private KeyGenerator() {}

    /**
     * v4 keys, secret key protected with passphrase-derived CFB (not AEAD): the form GnuPG
     * and other widely deployed OpenPGP tools can read.
     */
    private static OpenPGPKeyGenerator v4Generator() throws PGPException {
        return new OpenPGPKeyGenerator(OpenPGPImplementation.getInstance(), 4, false, new Date());
    }

    public static OpenPGPKey generate(Algorithm alg, String userId, char[] passphrase) throws PGPException {
        if (userId == null || userId.isBlank()) throw new IllegalArgumentException("User ID is required");
        if (passphrase == null || passphrase.length == 0) throw new IllegalArgumentException("Passphrase is required");

        // true = aead-protected secret keys where the key version supports it
        OpenPGPKeyGenerator gen = new OpenPGPKeyGenerator(OpenPGPImplementation.getInstance(), true, new Date());
        OpenPGPKeyGenerator.WithPrimaryKey builder;
        switch (alg) {
            case MLDSA65_ED25519_MLKEM768_X25519: builder = gen.mlDsa65Ed25519MlKem768X25519Key(userId); break;
            case MLDSA87_ED448_MLKEM1024_X448: builder = gen.mlDsa87Ed448MlKem1024X448Key(userId); break;
            case SLHDSA_128S_MLKEM768_X25519: builder = gen.slhDsaShake128sMlKem768X25519Key(userId); break;
            case SLHDSA_128F_MLKEM768_X25519: builder = gen.slhDsaShake128fMlKem768X25519Key(userId); break;
            case SLHDSA_256S_MLKEM1024_X448: builder = gen.slhDsaShake256sMlKem1024X448Key(userId); break;
            case ED25519_X25519: builder = gen.ed25519x25519Key(userId); break;
            case ED448_X448: builder = gen.ed448x448Key(userId); break;
            case RSA_3072: builder = v4Generator().compositeRSAKey(3072, userId); break;
            case RSA_4096: builder = v4Generator().compositeRSAKey(4096, userId); break;
            case ED25519_LEGACY_V4:
                // v4 key with legacy EdDSA / ECDH-Curve25519 packets: the flavour GnuPG understands
                builder = v4Generator()
                        .withPrimaryKey(g -> g.generateLegacyEd25519KeyPair())
                        .addUserId(userId)
                        .addSigningSubkey(g -> g.generateLegacyEd25519KeyPair())
                        .addEncryptionSubkey(g -> g.generateLegacyX25519KeyPair());
                break;
            default: throw new IllegalArgumentException("Unsupported algorithm " + alg);
        }
        // BC wipes the array it is given; hand it a copy so the caller keeps (and later wipes) its own.
        char[] copy = passphrase.clone();
        try {
            return builder.build(copy);
        } finally {
            java.util.Arrays.fill(copy, '\0');
        }
    }
}
