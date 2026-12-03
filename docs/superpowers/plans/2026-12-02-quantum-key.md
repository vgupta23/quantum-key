# Quantum Key Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Swing desktop app (single runnable JAR) that generates, imports, lists and exports OpenPGP keys, including post-quantum keys, stored in `secring.skr` / `pubring.pkr`.

**Architecture:** Thin Swing UI over three small services: an algorithm catalog (what can be generated, and whether it is quantum-resilient), a key generator, and a keyring store (read/write/merge OpenPGP keyrings). All crypto goes through Bouncy Castle's high-level `org.bouncycastle.openpgp.api` classes.

**Tech Stack:** Java 17+ (built/tested on Temurin 25), Maven, JUnit 5, `bcpg-jdk18on` 1.87 + `bcprov-jdk18on` 1.87 (shaded into the JAR), Swing.

**Spec:** `docs/superpowers/specs/2026-12-02-quantum-key-design.md`

## Global Constraints

- Bouncy Castle `bcpg-jdk18on` and `bcprov-jdk18on` version **1.87**, bundled in the JAR; run with `java -jar target/quantum-key.jar`.
- Java source/target level 17; no web server, no network access.
- Private keys always passphrase-encrypted; private keys never exported.
- Keyring files are concatenated binary OpenPGP transferable keys: `secring.skr` (secret), `pubring.pkr` (public). Default folder `~/.quantum-key/`, changeable in UI.
- Export format: ASCII-armored `.asc`, public keys only.
- Classical algorithms show a "not quantum-resilient" warning needing confirmation; the table has a PQ-safe column.
- PQC keys are v6; compatibility claims in README limited to what was actually tested; no gpg/sq/rnp is installed locally, so other tools are "unverified" unless found.
- Package `quantumkey`; Maven group `local.quantumkey`, artifact `quantum-key`.

## Review Focus

- Keyring file missing or empty on first launch: UI shows an empty table, no error.
- Corrupt or truncated keyring / import file: clear error message, existing keyrings untouched.
- Importing the same key twice (or its public part when the secret is already held): no duplicates.
- Import file containing several keys or a non-key file (e.g. a text file): all keys imported, or a clear "no keys found" message.
- Wrong or empty passphrase / mismatched confirmation at generation: rejected before any file is written.

---

### Task 1: Project scaffold and algorithm catalog

**Files:**
- Create: `pom.xml`, `.gitignore`, `src/main/java/quantumkey/Algorithm.java`
- Test: `src/test/java/quantumkey/AlgorithmTest.java`

**Interfaces:**
- Produces: `enum Algorithm` with constants `MLDSA65_ED25519_MLKEM768_X25519`, `MLDSA87_ED448_MLKEM1024_X448`, `SLHDSA_128S_MLKEM768_X25519`, `SLHDSA_128F_MLKEM768_X25519`, `SLHDSA_256S_MLKEM1024_X448`, `ED25519_X25519`, `ED448_X448`, `RSA_3072`, `RSA_4096`, `CLASSIC_DEFAULT` (BC `classicKey`); methods `String displayName()`, `boolean quantumResilient()`, `int keyVersion()` (6 for PQC and Ed25519/Ed448 constants per BC, else 4 or whatever BC emits — see Step 3), `static Optional<Algorithm> ...` not needed. Also `static String describeAlgorithm(PGPPublicKey)`/`static boolean isQuantumResilient(PGPPublicKey)` classifying an existing key by its `PublicKeyAlgorithmTags` id (ML-DSA/ML-KEM/SLH-DSA composites = true; everything else = false).

- [ ] **Step 1: Write failing tests** in `AlgorithmTest`: `pqcAlgorithmsAreQuantumResilient` (all five PQC constants → true), `classicalAlgorithmsAreNot` (ED25519_X25519, ED448_X448, RSA_*, CLASSIC_DEFAULT → false), `displayNamesAreUniqueAndNonEmpty`, `classifiesPublicKeyAlgorithmTags` (assert `isQuantumResilient` on a tag-level helper `isQuantumResilientTag(int)` for `PublicKeyAlgorithmTags.MLDSA65_Ed25519` → true, `RSA_GENERAL` → false).
- [ ] **Step 2: Create `pom.xml`** (Java 17, JUnit 5 + surefire, BC 1.87 deps, maven-shade-plugin producing `target/quantum-key.jar` with `Main-Class: quantumkey.Main` and signature files excluded from BC jars; exclude `META-INF/versions/**/module-info.class`). Run `mvn -q test` → fails: `Algorithm` not found.
- [ ] **Step 3: Implement `Algorithm`** with the signatures above. `keyVersion()` is informational for the UI; record the real version by generating in Task 2 rather than hard-coding where unknown.
- [ ] **Step 4: Run** `mvn -q test` → AlgorithmTest passes.
- [ ] **Step 5: Commit** `git init` first if no repo; message `feat: algorithm catalog`.

### Task 2: Key generation

**Files:**
- Create: `src/main/java/quantumkey/KeyGenerator.java`
- Test: `src/test/java/quantumkey/KeyGeneratorTest.java`

**Interfaces:**
- Consumes: `Algorithm` (Task 1).
- Produces: `final class KeyGenerator { static OpenPGPKey generate(Algorithm alg, String userId, char[] passphrase) throws PGPException }`. Throws `IllegalArgumentException` for blank userId or empty passphrase. Uses `new OpenPGPApi().generateKey()`-style `OpenPGPKeyGenerator` (`new OpenPGPKeyGenerator(OpenPGPImplementation.getInstance(), true, new Date())`) and the matching builder methods: `mlDsa65Ed25519MlKem768X25519Key(userId)`, `mlDsa87Ed448MlKem1024X448Key`, `slhDsaShake128sMlKem768X25519Key`, `slhDsaShake128fMlKem768X25519Key`, `slhDsaShake256sMlKem1024X448Key`, `ed25519x25519Key`, `ed448x448Key`, `singletonRSAKey`/`compositeRSAKey(bits, userId)`, `classicKey(userId)`; then `.build(passphrase)`.

- [ ] **Step 1: Write failing tests** (JUnit parametrised over all `Algorithm` values): `generatesKeyForEveryAlgorithm` (non-null, user ID equals input, primary key algorithm tag not zero, `Algorithm.isQuantumResilient` of primary key equals `alg.quantumResilient()`); `pqcKeysAreVersion6`; `secretKeyIsPassphraseProtected` (re-parse encoded key with `OpenPGPKeyReader.parseKey`, unlocking with a wrong passphrase fails and the right one succeeds); `rejectsBlankUserIdOrEmptyPassphrase`; `roundTripsThroughEncoding` (encode, parse, same fingerprint). RSA tests may be slow; keep.
- [ ] **Step 2: Run** → fail (class missing).
- [ ] **Step 3: Implement `KeyGenerator.generate`** as above. If BC 1.87 lacks a builder for some enum constant, remove that constant from `Algorithm` and note it in the README rather than hand-rolling it.
- [ ] **Step 4: Run** `mvn -q test -Dtest=KeyGeneratorTest` → pass. Record observed key versions for the README.
- [ ] **Step 5: Commit** `feat: key generation for pqc and classical algorithms`.

### Task 3: Keyring store

**Files:**
- Create: `src/main/java/quantumkey/KeyringStore.java`, `src/main/java/quantumkey/KeyRow.java`
- Test: `src/test/java/quantumkey/KeyringStoreTest.java`

**Interfaces:**
- Consumes: `Algorithm.isQuantumResilient(PGPPublicKey)`, `Algorithm.describeAlgorithm(PGPPublicKey)`, `KeyGenerator` (tests only).
- Produces:
  - `record KeyRow(String type /* "PUB" or "SEC" */, String userId, String keyId /* 16 hex */, String algorithm, int version, Date created, Date expires /* null = never */, String fingerprint, boolean quantumResilient)`.
  - `final class KeyringStore { KeyringStore(Path dir); Path secring(); Path pubring(); List<KeyRow> list() throws IOException; void addKey(OpenPGPKey key) throws IOException /* secret ring to secring, certificate to pubring */; void addCertificate(OpenPGPCertificate cert) throws IOException; List<OpenPGPCertificate> certificates() throws IOException; }`
- Behaviour: creates `dir` if missing; missing/empty files read as empty; writes via temp file + atomic move; secring file permissions set owner-only where the OS supports it; adding a key already present (same primary fingerprint) replaces it rather than duplicating, and a secret key adds its certificate to pubring; adding a certificate for a fingerprint already held keeps one entry.

- [ ] **Step 1: Write failing tests**: `emptyDirListsNothing`; `addKeyWritesBothFiles` (generated key → `list()` has one SEC and one PUB row with matching fingerprint and `quantumResilient` true for an ML-DSA key); `addingSameKeyTwiceDoesNotDuplicate`; `addCertificateWhenSecretAlreadyHeldDoesNotDuplicate`; `corruptSecringThrowsIOExceptionAndLeavesFilesUnchanged` (write garbage bytes, call `list()` expecting `IOException` mentioning the file name); `survivesReopen` (new `KeyringStore` on same dir lists the same rows).
- [ ] **Step 2: Run** → fail.
- [ ] **Step 3: Implement** with `OpenPGPKeyReader.parseKeys(byte[])` / `parseCertificates(byte[])` for reading and concatenating each item's `getEncoded()` for writing. Row fields come from `getPrimaryKey().getPGPPublicKey()` (algorithm, version, creation time, expiry) and `OpenPGPCertificate.getAllUserIds()` (first user ID, or empty string).
- [ ] **Step 4: Run** `mvn -q test -Dtest=KeyringStoreTest` → pass.
- [ ] **Step 5: Commit** `feat: keyring store`.

### Task 4: Import and export

**Files:**
- Create: `src/main/java/quantumkey/KeyTransfer.java`
- Test: `src/test/java/quantumkey/KeyTransferTest.java`

**Interfaces:**
- Consumes: `KeyringStore` (Task 3).
- Produces: `final class KeyTransfer { static int importFile(KeyringStore store, Path file) throws IOException /* returns number of keys/certificates imported; throws IOException("No OpenPGP keys found in <name>") when zero */; static void exportPublic(KeyringStore store, Collection<String> fingerprints, Path target) throws IOException /* ASCII-armored public certificates only; throws IllegalArgumentException for empty selection or unknown fingerprint */ }`

- [ ] **Step 1: Write failing tests**: `exportContainsArmorHeaderAndNoSecretMaterial` (output starts with `-----BEGIN PGP PUBLIC KEY BLOCK-----`, does not contain `PRIVATE KEY BLOCK`, and parsing it with `parseKeysOrCertificates` yields certificates, never an `OpenPGPKey` with secret material); `exportThenImportIntoFreshStoreRestoresPublicRow` (PQC key); `importsBinaryAndArmoredFiles`; `importsMultipleKeysFromOneFile` (returns 2); `importingTextFileThrowsNoKeysFound`; `importingSecretKeyFileFillsBothRings`; `exportEmptySelectionRejected`.
- [ ] **Step 2: Run** → fail.
- [ ] **Step 3: Implement** using `OpenPGPKeyReader.parseKeysOrCertificates(byte[])` (items that are `OpenPGPKey` go to `addKey`, others to `addCertificate`) and `OpenPGPCertificate.toAsciiArmoredString()` (or armored output stream if that method is absent) on `toCertificate()` copies, so secret packets can't leak.
- [ ] **Step 4: Run** `mvn -q test -Dtest=KeyTransferTest` → pass.
- [ ] **Step 5: Commit** `feat: key import and public export`.

### Task 5: Swing UI

**Files:**
- Create: `src/main/java/quantumkey/Main.java`, `src/main/java/quantumkey/MainFrame.java`, `src/main/java/quantumkey/GenerateDialog.java`
- Test: `src/test/java/quantumkey/GenerateDialogValidationTest.java`

**Interfaces:**
- Consumes: `KeyringStore`, `KeyGenerator`, `KeyTransfer`, `Algorithm`, `KeyRow`.
- Produces: `Main.main(String[])` launches `MainFrame` (`new MainFrame(Path defaultDir)`). `GenerateDialog` has a pure, headless-testable validator: `static Optional<String> validate(String userId, char[] pass, char[] confirm)` returning an error message or empty when valid.
- UI: toolbar buttons Generate Key / Import Keys / Export Public Key(s) / Refresh / Keyring Folder…; `JTable` with columns Type, User ID, Key ID, Algorithm, Ver, Created, Expires, Fingerprint, PQ-safe (PUB and SEC rows; classical rows' PQ-safe cell reads "NO"); multi-select enabled; export button exports selected rows' fingerprints. Generate dialog: user ID field, algorithm combo (PQC entries first, classical entries labelled "(not quantum-resilient)"), passphrase + confirm, OK disabled until `validate` passes. Selecting OK on a classical algorithm shows a warning `JOptionPane` (YES/NO) with the text "This algorithm is NOT quantum-resilient. Keys can be broken by a future quantum computer. Continue anyway?"; NO returns to the dialog. Key generation runs off the EDT in a `SwingWorker` with a busy cursor; errors show in an error dialog and leave keyrings untouched.

- [ ] **Step 1: Write failing tests** in `GenerateDialogValidationTest`: blank user ID rejected; empty passphrase rejected; mismatched confirm rejected; valid input returns `Optional.empty()`.
- [ ] **Step 2: Run** → fail.
- [ ] **Step 3: Implement** `GenerateDialog.validate`, then the dialog, frame and `Main`. Keep UI code free of crypto logic beyond calling the services.
- [ ] **Step 4: Verify manually**: `mvn -q package`, `java -jar target/quantum-key.jar`; generate an ML-DSA-65+Ed25519 key (no warning), then an RSA-3072 key (warning appears; NO aborts; YES proceeds), confirm table shows both with correct PQ-safe values, export the PQC public key, delete the keyring folder, import the exported file and see a PUB row. Screenshot-free check is fine; report what was observed.
- [ ] **Step 5: Commit** `feat: swing ui`.

### Task 6: README, compatibility notes, final verification

**Files:**
- Create: `README.md`

- [ ] **Step 1: Write `README.md`** covering: purpose; requirements (Java 17+ to run; JDK 17+ and Maven 3.8+ to build; Bouncy Castle `bcpg-jdk18on` / `bcprov-jdk18on` 1.87, bundled; verified on Temurin 25.0.5 and Maven 3.10.2, macOS); build and run commands; keyring layout and default folder; algorithm table with quantum-resilient yes/no; usage of each button; security notes (passphrase protection, `secring.skr` keep private, exports public only); **Compatibility assumptions**: PQC keys follow `draft-ietf-openpgp-pqc` as implemented in BC 1.87 (a draft, not an RFC; algorithm IDs may change in later drafts so keys generated now may need regeneration); v6 keys follow RFC 9580; consumers must support v6 keys and the PQC algorithms; list of tools actually tested (state "none available locally: gpg, sq, rnp not found" unless a tool is found and tested; then give its version and the result) and a note that classical Ed25519/RSA keys are the safe choice for interoperability with older tools.
- [ ] **Step 2: Run the full verification**: `mvn -q clean package` → all tests pass and `target/quantum-key.jar` exists; `java -jar target/quantum-key.jar` starts (or, headless, `java -Djava.awt.headless=true -cp target/quantum-key.jar quantumkey.Main` fails only with a HeadlessException, not ClassNotFound). Check whether `gpg`, `sq` or `rnp` exist and, if so, try importing an exported key and record the outcome in the README.
- [ ] **Step 3: Commit** `docs: readme and compatibility notes`.

---

## Self-review notes
- Spec coverage: generation + warning (T1,T2,T5), secring/pubring (T3), import (T4), export public (T4,T5), table of existing keys (T3,T5), requirements doc and interoperability notes (T6), Swing JAR (T1,T5). Passphrase S2K uses BC's `build(char[])` defaults; the README states what BC 1.87 actually applies.
- Types are consistent: `Algorithm` (T1) → `KeyGenerator` (T2) → `KeyringStore`/`KeyRow` (T3) → `KeyTransfer` (T4) → UI (T5).
