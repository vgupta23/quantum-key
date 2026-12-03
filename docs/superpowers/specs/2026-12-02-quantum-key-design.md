# Quantum Key: design

## Intent
A standalone desktop tool to generate, import, view and export OpenPGP keys, including post-quantum (PQC) keys, using Bouncy Castle. Private keys live in `secring.skr`, public keys in `pubring.pkr`. Exported public keys must be usable by other OpenPGP implementations.

## Goals
- Generate keys; the user picks the algorithm. Non-quantum-resilient choices show a warning and need confirmation.
- Import key files (binary or ASCII-armored); secret keys go to `secring.skr`, public keys to `pubring.pkr`.
- Table of every key in both keyrings: user ID, key ID, fingerprint, algorithm, key version, created, expires, type (public/secret), quantum-resilient flag.
- Export selected public keys as ASCII-armored `.asc`. Private keys are never exported.
- README documenting Java version, Bouncy Castle version, build and run steps, and compatibility assumptions.

## Non-goals
Encrypting or signing files/messages, keyservers, web UI, key revocation or trust management.

## Anti-goals
- A proprietary key format that only this tool can read.
- Silently generating a non-PQC key.
- Writing private keys unencrypted, or any network access.

## Constraints
- Bouncy Castle `bcpg-jdk18on` + `bcprov-jdk18on` 1.87, bundled in the JAR (no separate install).
- Java 17+ (built and tested on Java 25). Maven build, `java -jar` run.
- Keyring files are plain concatenated OpenPGP transferable keys, binary, as GnuPG's legacy keyrings were.

## Approaches considered
1. **Swing desktop app in a single JAR (chosen).** No server, nothing listens on a port, runs anywhere with Java. Plainer look.
2. Browser UI served by a local embedded server. Nicer UI, but private keys pass through a local HTTP port and it needs a browser. Rejected.
3. JavaFX. Better looking but needs separate platform runtime modules, which breaks "run the JAR standalone". Rejected.

## Interoperability design (my calls, documented in README)
Interoperability is a stated requirement, and PQC support across OpenPGP tools is uneven. So the algorithm list has two tiers:
- **Post-quantum (OpenPGP PQC draft, v6 keys):** ML-DSA-65+Ed25519 / ML-DSA-87+Ed448 (signing), ML-KEM-768+X25519 / ML-KEM-1024+X448 (encryption), SLH-DSA-SHAKE (signing). A PQC identity is generated as a primary signing key plus an encryption subkey. These follow `draft-ietf-openpgp-pqc` as implemented in BC 1.87. The draft is not yet an RFC, so algorithm IDs and packet details could change; the README states the draft revision BC 1.87 targets and which other tools were actually tested.
- **Classical (not quantum-resilient, warned):** Ed25519/X25519 (RFC 9580 v6 and RFC 4880 v4 option), ECDSA P-256, RSA 3072/4096. These work with essentially every OpenPGP tool and are the fallback for compatibility.
- Key version (v4 vs v6) is shown in the table. PQC keys are always v6.
- Compatibility claims in the README are limited to what I verify: I will test round-trip export/import with whatever OpenPGP tools are installed locally (gpg, sq, etc.) and record versions and results. Untested tools are listed as "unverified".

## UI sketch
```
[Generate Key] [Import Keys] [Export Public Key(s)] [Refresh]
| Type | User ID | Key ID | Algorithm | Ver | Created | Expires | Fingerprint | PQ-safe |
| PUB  | alice   | 3F2A.. | ML-DSA-65+Ed25519 | 6 | ... | never | ... | yes |
| SEC  | alice   | ...    | RSA-3072 | 4 | ... | ...  | ... | NO  |
```
Generate dialog: user ID, algorithm dropdown (PQC first, classical marked "not quantum-resilient"), passphrase + confirm, optional expiry. Choosing a classical algorithm shows a warning dialog needing confirmation. Keyring folder defaults to `~/.quantum-key/` and can be changed.

## Left to the builder
Package layout, tests (unit tests for keyring round-trip and warning logic), exact table styling, error messages, passphrase S2K parameters (use the strongest BC supports, e.g. Argon2 for v6, else iterated-salted SHA-256 + AES-256).
