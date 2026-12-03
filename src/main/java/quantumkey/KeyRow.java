package quantumkey;

import java.util.Date;

/** One line of the keyring table. {@code expires} is null for keys that never expire. */
public record KeyRow(
        String type, // "PUB" or "SEC"
        String userId,
        String keyId, // 16 hex digits
        String algorithm,
        int version,
        Date created,
        Date expires,
        String fingerprint,
        boolean quantumResilient) {}
