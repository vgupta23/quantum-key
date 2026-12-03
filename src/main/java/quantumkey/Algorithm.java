package quantumkey;

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPPublicKey;

/** Key types the app can generate, and helpers to classify existing keys. */
public enum Algorithm {
    MLDSA65_ED25519_MLKEM768_X25519("ML-DSA-65+Ed25519 / ML-KEM-768+X25519", true),
    MLDSA87_ED448_MLKEM1024_X448("ML-DSA-87+Ed448 / ML-KEM-1024+X448", true),
    SLHDSA_128S_MLKEM768_X25519("SLH-DSA-SHAKE-128s / ML-KEM-768+X25519", true),
    SLHDSA_128F_MLKEM768_X25519("SLH-DSA-SHAKE-128f / ML-KEM-768+X25519", true),
    SLHDSA_256S_MLKEM1024_X448("SLH-DSA-SHAKE-256s / ML-KEM-1024+X448", true),
    ED25519_LEGACY_V4("Ed25519 / Curve25519, v4 (works with GnuPG)", false),
    RSA_3072("RSA 3072, v4 (works with GnuPG)", false),
    RSA_4096("RSA 4096, v4 (works with GnuPG)", false),
    ED25519_X25519("Ed25519 / X25519, RFC 9580 v6 (not GnuPG)", false),
    ED448_X448("Ed448 / X448, RFC 9580 v6 (not GnuPG)", false);

    private final String displayName;
    private final boolean quantumResilient;

    Algorithm(String displayName, boolean quantumResilient) {
        this.displayName = displayName;
        this.quantumResilient = quantumResilient;
    }

    public String displayName() {
        return displayName;
    }

    public boolean quantumResilient() {
        return quantumResilient;
    }

    /** Label used in the combo box: classical entries are flagged. */
    public String menuLabel() {
        return quantumResilient ? displayName : displayName + "  (not quantum-resilient)";
    }

    public static boolean isQuantumResilientTag(int tag) {
        switch (tag) {
            case PublicKeyAlgorithmTags.MLDSA65_Ed25519:
            case PublicKeyAlgorithmTags.MLDSA87_Ed448:
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
            case PublicKeyAlgorithmTags.MLKEM768_X25519:
            case PublicKeyAlgorithmTags.MLKEM1024_X448:
                return true;
            default:
                return false;
        }
    }

    public static boolean isQuantumResilient(PGPPublicKey key) {
        return isQuantumResilientTag(key.getAlgorithm());
    }

    public static String describeAlgorithm(PGPPublicKey key) {
        int tag = key.getAlgorithm();
        switch (tag) {
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_ENCRYPT:
            case PublicKeyAlgorithmTags.RSA_SIGN:
                return "RSA " + key.getBitStrength();
            case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
            case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
                return "ElGamal " + key.getBitStrength();
            case PublicKeyAlgorithmTags.DSA: return "DSA " + key.getBitStrength();
            case PublicKeyAlgorithmTags.ECDH: return "ECDH";
            case PublicKeyAlgorithmTags.ECDSA: return "ECDSA";
            case PublicKeyAlgorithmTags.EDDSA_LEGACY: return "EdDSA (legacy)";
            case PublicKeyAlgorithmTags.X25519: return "X25519";
            case PublicKeyAlgorithmTags.X448: return "X448";
            case PublicKeyAlgorithmTags.Ed25519: return "Ed25519";
            case PublicKeyAlgorithmTags.Ed448: return "Ed448";
            case PublicKeyAlgorithmTags.MLDSA65_Ed25519: return "ML-DSA-65+Ed25519";
            case PublicKeyAlgorithmTags.MLDSA87_Ed448: return "ML-DSA-87+Ed448";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s: return "SLH-DSA-SHAKE-128s";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f: return "SLH-DSA-SHAKE-128f";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s: return "SLH-DSA-SHAKE-256s";
            case PublicKeyAlgorithmTags.MLKEM768_X25519: return "ML-KEM-768+X25519";
            case PublicKeyAlgorithmTags.MLKEM1024_X448: return "ML-KEM-1024+X448";
            default: return "Algorithm #" + tag;
        }
    }
}
