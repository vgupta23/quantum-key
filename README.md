# Quantum Key

A small desktop app (one runnable JAR, no web server) that generates, imports, lists and exports
**OpenPGP keys, including post-quantum keys**, using [Bouncy Castle](https://www.bouncycastle.org/).

- Secret keys → `secring.skr`, public keys → `pubring.pkr` (plain concatenated binary OpenPGP keys).
- Warns, and asks for confirmation, if you pick an algorithm that is **not quantum-resilient**.
- Table of every key in both keyrings (type, user ID, key ID, algorithm, version, created, expires,
  fingerprint, PQ-safe).
- Exports public keys as ASCII-armored `.asc` files for sharing. Private keys are never exported.

## Requirements

| What | Version | Needed for |
|---|---|---|
| Java (JRE or JDK) | **17 or newer** (built and tested on Temurin 25.0.5.1) | running |
| JDK + Apache Maven | JDK 17+, Maven 3.8+ (tested with Maven 3.10.2) | building only |
| Bouncy Castle `bcpg-jdk18on` | **1.87** | OpenPGP + post-quantum keys |
| Bouncy Castle `bcprov-jdk18on` | **1.87** | crypto provider (ML-DSA, ML-KEM, SLH-DSA, Ed25519, ...) |
| JUnit Jupiter | 5.11.4 | tests only |
| maven-shade-plugin / maven-surefire-plugin | 3.6.0 / 3.5.2 | build / tests |
| A graphical desktop | any (Swing) | running (not usable on a headless server) |

Bouncy Castle is bundled into the JAR (about 8 MB), so end users only need Java 17+. The two Bouncy
Castle libraries come from Maven Central (`org.bouncycastle`); version **1.87** is the one this project was built
and tested against; it contains the OpenPGP post-quantum key types (ML-DSA, ML-KEM, SLH-DSA).
Other versions were not tried. Everything was verified on macOS 27.2 (arm64).

## Build and run

```bash
mvn clean package            # runs the tests, produces target/quantum-key.jar
java -jar target/quantum-key.jar                 # keyrings in ~/.quantum-key/
java -jar target/quantum-key.jar /path/to/dir    # keyrings in another folder
```

`mvn clean package -DskipTests` builds without tests. The full test run takes about two minutes
(RSA and SLH-DSA key generation is slow). The two interoperability tests (below) are skipped
automatically if `gpg` / `sq` are not installed.

## Using it

- **Generate Key…** choose a user ID (`Name <email>`), an algorithm and a passphrase. The secret key
  is stored passphrase-encrypted in `secring.skr`; its public certificate goes to `pubring.pkr`.
  Choosing a non-quantum-resilient algorithm shows a warning that you must confirm.
- **Import Keys…** reads binary or ASCII-armored files containing one or more keys. Secret keys fill
  both rings; public keys go to `pubring.pkr`. Re-importing a key never creates a duplicate.
- **Export Public Key(s)…** select rows, save an armored `.asc` file. Safe to share publicly.
- **Keyring Folder…** switch to another folder. **Refresh** re-reads the files.

Keep `secring.skr` private (it is created owner-readable only, where the OS supports it) and back it up.
Lose the passphrase and the secret keys cannot be recovered.

## Algorithms

| Algorithm | Quantum-resilient | Key version | Notes |
|---|---|---|---|
| ML-DSA-65+Ed25519 / ML-KEM-768+X25519 | **yes** | v6 | recommended PQC default |
| ML-DSA-87+Ed448 / ML-KEM-1024+X448 | **yes** | v6 | higher security level, larger keys |
| SLH-DSA-SHAKE-128s / 128f / 256s + ML-KEM | **yes** | v6 | hash-based signatures, very large signatures |
| Ed25519 / Curve25519 (legacy packets) | no | v4 | works with GnuPG |
| RSA 3072, RSA 4096 | no | v4 | works with GnuPG |
| Ed25519 / X25519, Ed448 / X448 (RFC 9580) | no | v6 | modern keys; **GnuPG 2.5 rejects them** |

Post-quantum identities are a composite signing primary key and signing/encryption subkeys: the
ML-DSA/SLH-DSA signature key and ML-KEM encryption key are combined with a classical key (Ed25519/X25519
or Ed448/X448) as specified by the OpenPGP post-quantum draft, so they stay secure if either half holds.

Generated keys carry Bouncy Castle's default **5-year expiry** (shown in the Expires column). The
generate dialog does not yet let you choose a different expiry or "never".

## Compatibility (what was actually tested)

Interoperability was tested with real tools on 2026-12-02, using the automated tests
`SequoiaInteropTest` and `GpgInteropTest` (reports are written to `target/*-interop-report.txt`).

**Sequoia-PGP `sq` 1.5.1 (sequoia-openpgp 2.5.0): works with every algorithm.** For all 10
algorithms, `sq` reads the exported public key, imports `secring.skr`, signs a file using our
passphrase-protected secret key, and verifies the signature against the exported `.asc`.
This includes all five post-quantum options.

**GnuPG 2.5.24 (libgcrypt 1.12.4):**

| Algorithm | Import public | Import `secring.skr` | Sign / verify |
|---|---|---|---|
| Ed25519 / Curve25519 (v4) | yes | yes | yes |
| RSA 3072, RSA 4096 (v4) | yes | yes | yes |
| ML-DSA / ML-KEM / SLH-DSA (all five) | **no** (unsupported algorithms 30-34; SLH-DSA 128f and 256s: "signature packet: too much data") | no | n/a |
| Ed25519 / Ed448, RFC 9580 v6 | **no** (unsupported algorithms 27, 28) | no | n/a |

So **GnuPG, the most widely installed OpenPGP tool, cannot use post-quantum keys (or RFC 9580 v6
keys) at the time of writing.** If you must interoperate with GnuPG, use the v4 Ed25519 or RSA
options, which are *not* quantum-resilient. This is a property of the tools, not of this app.

Not tested (unverified): OpenPGP.js, GopenPGP/Proton, RNP/Thunderbird, Kleopatra, PGP/Symantec.
Do not assume support for the post-quantum algorithms in these without checking.

### Assumptions to be aware of

- **The post-quantum format is a draft, not a final RFC.** Bouncy Castle 1.87 implements the OpenPGP
  post-quantum specification (IETF `draft-ietf-openpgp-pqc`) with algorithm IDs 30-36
  (ML-DSA-65+Ed25519 = 30, ML-DSA-87+Ed448 = 31, SLH-DSA-SHAKE-128s/128f/256s = 32/33/34,
  ML-KEM-768+X25519 = 35, ML-KEM-1024+X448 = 36). If the final standard changes any identifier or
  encoding, keys generated now may become unreadable by newer tools and need regenerating. The exact
  draft revision was not pinned by this project; Sequoia 1.5.1 accepted every key.
- Version 6 keys follow RFC 9580. Version 4 keys follow RFC 4880 with the legacy EdDSA/ECDH packet
  forms that GnuPG uses.
- v4 secret keys use passphrase-based CFB protection (not AEAD) because GnuPG cannot read
  AEAD-protected v4 secret keys (tested: `read_block: read error: Not implemented`). for v6 keys the
  generator is asked for AEAD protection (Sequoia unlocks them with the passphrase; the on-disk
  protection mode was not inspected further).
- The `.skr` / `.pkr` files are ordinary binary OpenPGP key packets with non-standard file names. Other
  tools can import them explicitly (`gpg --import secring.skr`, `sq key import secring.skr`), but they will
  not find them automatically.

## Project layout

```
src/main/java/quantumkey/
  Algorithm.java       supported algorithms, quantum-resilient flag, classification of existing keys
  KeyGenerator.java    key generation (Bouncy Castle high-level OpenPGP API)
  KeyringStore.java    reads/writes secring.skr and pubring.pkr, de-duplicates by fingerprint
  KeyTransfer.java     import files, export armored public keys
  GenerateDialog.java, MainFrame.java, Main.java    Swing UI
src/test/java/quantumkey/    unit tests + gpg and sq interoperability tests
docs/architecture.html       architecture diagram and implementation notes
docs/superpowers/            design and implementation plan
```

## Architecture

See the [architecture diagram and implementation notes](https://htmlpreview.github.io/?https://github.com/vgupta23/quantum-key/blob/master/docs/architecture.html)
(source: [`docs/architecture.html`](docs/architecture.html)). GitHub shows HTML files as source, so the
first link renders the page through htmlpreview.github.io; you can also open the file locally in a browser.
