# Independent XML signature interoperability checks

This development-only host oracle verifies the exact public XML and X.509-encoded
public key bytes captured from a fresh KotlinXmlSigner run. The hardened JDK XML
parser reads the document; Apache Santuario 4.0.4 supplies canonicalization and
signature/reference processing. The seventeen Kotlin
sources have no product dependency, friend path, signing operation, private key,
provider registration or network operation. This is not a desktop product API.

The enveloped corpus contains EI001–EI120: 108 EC and 12 RSA signatures. The predeclared
[matrix](matrix.json) defines three scenarios per fixture:

| Scenario | SignatureValue | References | Complete signature | Expected diagnostics |
| --- | --- | --- | --- | --- |
| Original captured XML | true | true | true | 0 |
| Payload modified, original SignedInfo retained | true | false | false | 6 |
| SignedInfo modified, original signature retained | false | true | false | 1 |

One dataset requires exactly 360 rows, 1, 080 Boolean observations, 120 mutation
relationships and 840 classified negative runtime diagnostics. Exceptions remain
distinct from a false verification. An unsupported algorithm or missing row fails
the same matrix. The validator checks exact diagnostic contexts, URI/digest
content, quantities and provider identity/order; extra or missing diagnostics fail.
Compiler/analyzer warnings and positive-case runtime warnings must remain zero.
Twelve IO-only transport mutants must all be rejected by the same validator.

For Android captures, **the oracle runs on the host over bytes produced on ART**.
It does not measure ART coverage or execute Santuario on Android. Embedded
KeyInfo and signer trust are not assessed. This check does not qualify a release,
hardware/ARM devices, all algorithms or the complete library scope.

## Local build and dependency contract

Use the checkout's pinned JDK 27, Kotlin 2.4.21 compiler, maintained primary
analyzer and native formatter. Resolve the two exact runtime artifacts in
[dependencies.json](dependencies.json) through the repository build, its locks
and dependency verification. No script here downloads or installs anything.
Network resolution must be explicitly requested in the owning build workflow;
an empty cache fails without that authorization. No previous machine receipt is
an input to a new checkout's qualification.

The isolated Gradle build compiles only `src/main/kotlin`, with module name `ecdsa_independent_creation`,
JVM target 17, Kotlin language/API 2.4, `-Xexplicit-api=strict`,
`-Xjsr305=strict`, `-Werror`, `-no-stdlib`, `-no-reflect` and
`-Xuse-fast-jar-file-system=false`. The explicit compilation/runtime classpath is
the pinned stdlib plus xmlsec; never the product or its dependencies. Apply the
same full maintained primary configuration as other own Kotlin code, including
warnings-as-errors and no unresolved analysis diagnostics. Check native ktfmt
separately. The two narrowly documented exception observers in the Kotlin source
record unexpected failures; neither can accept an invalid input. Revisit them if
their observation scope changes.

The owning build exports a **fresh** runtime manifest conforming to
[CONTRACT.md](CONTRACT.md). It binds all seventeen sources, all fifty-seven compiled
resources, both JARs, the JDK executable and local compile/primary/format receipts.
The runner rechecks those bytes and the complete runtime membership before every
dataset. Compiled classes, tools, artifacts and receipts stay in ignored `build/`;
none are distributed with this source recipe. From the repository root, run:

```powershell
pwsh -NoProfile -File tooling/verification-build/Interop-Qualify.ps1 `
  -OutputDirectory development/interop-verification/build/quality-001 `
  -FormatterExecutable <pinned-native-ktfmt.exe> -UpdateLocks
```

This uses the root Gradle wrapper with `-p development/interop-verification`,
offline resolution, strict dependency verification and noncached compiler task
execution. `-UpdateLocks` is an explicit first-build/update operation: Gradle
generates the actual project and settings locks, the helper preserves the
source-package before-image, checks their exact coordinates/configurations against
`lock-policy.json`, checks every other payload stayed byte-identical, then binds
only `gradle.lockfile` and `settings-gradle.lockfile`.
Omit that switch for subsequent locked reproduction. Local strict verification
metadata preserves existing repository toolchain checksums and adds only the
already pinned Santuario artifact/POM and its Maven parent metadata. Failure to
resolve a cached artifact is a failure, not permission to download or weaken
verification. Run the repository analyzer/bootstrap and select the existing JDK
and short socket directory before invoking the helper; it never installs them.

Compilation, current maintained full analysis and native ktfmt execute separately.
The exported `runtime.json` and gate receipts appear only after their actual
native results pass and their live source/class/dependency bytes still match.
The source-package refresh admits only the two requested named Gradle locks, not source
rewrites. No signature or oracle workload is executed by this quality command.

## Captures and execution

Run the product's host harness or the separate Android consumer first. Captures
must come from that execution; this oracle never recreates product signatures.
An index binds exactly 240 public files and fresh producer provenance. Paths in
local manifests may be absolute, or relative to the manifest that contains them.
Never put generated XML, keys, APKs, receipts or local path manifests in Git.

For a normal fresh Android cell created by `development/android-verification`:

```powershell
pwsh -NoProfile -File development/interop-verification/tools/New-AndroidIndex.ps1 `
  -CellResult <current-cell-result.json> -ExpectedCellResultSha256 <sha256> `
  -DatasetId api30-debug -DestinationDirectory development/interop-verification/build/index-api30-debug
```

The adapter revalidates native reports, APK/API/ABI, all ten ADB child terminals,
all twelve Android transport controls and the ZIP's exact 240-file manifest.
It binds the original instrumentation stdout and rejects unknown native fields.
It does not execute ADB or an emulator. A failed cell cannot be used. If a future
IO-only reader failure requires reconciliation, preserve the failed parent and
write a separately reviewed adapter binding the same successful native stdout;
never rewrite it as parent success or silently reuse a historical exception.

For either producer, prepare the index using the contract, then bind without
copying the public files:

```powershell
pwsh -NoProfile -File development/interop-verification/tools/Prepare-Dataset.ps1 `
  -CaptureIndex <fresh-capture-index.json> -ExpectedCaptureIndexSha256 <sha256> `
  -DestinationDirectory development/interop-verification/build/dataset-api30-debug
pwsh -NoProfile -File development/interop-verification/tools/Run-Dataset.ps1 `
  -Dataset <input-bindings.json> -ExpectedDatasetSha256 <sha256> `
  -RuntimeManifest <fresh-runtime.json> -ExpectedRuntimeManifestSha256 <sha256> `
  -DestinationDirectory development/interop-verification/build/run-api30-debug
```

`Run-Dataset` starts one bounded owned JVM and retains complete stdout/stderr,
native identity/exit, parsed rows and controls. It clears JVM injection environment
variables and supplies an explicit three-entry classpath. It does not globally
silence logging. Outputs use create-new semantics; a failed attempt stays intact.
Use `Run-Batch.ps1 -BatchManifest <file> -ExpectedBatchManifestSha256 <sha256>
-DestinationDirectory <new-build-directory>` for up to five sequential datasets
(one host and four Android cells). Every dataset must independently pass the same
360/1, 080/840 criteria. A partial batch never produces a successful aggregate.

Source provenance and local upstream license declarations are recorded in
[source-provenance.json](source-provenance.json) and [licenses/README.md](licenses/README.md).
These identify reusable source and dependency bytes, not executed results.

## Detached raw-octet captures

`DetachedOracleMain` is a separate bounded host oracle. Its closed modes are
`PORTABLE40` (DD001–DD040) and `ANDROID_KEYSTORE1` (DD192 only). Each capture has
`document.xml`, `public-key.x509`, `resource.bin` and `reference-uri.txt`. The
resource can be empty. URI bytes have no BOM or newline. Resources remain exact
raw octets, including invalid UTF-8 and XML/DTD-looking bytes; they are never
parsed or fetched. Ordinal recipes fix algorithms, public fixture keys and payload
hashes independently of signature XML. DD192 uses the supplied device public key.

The three scenarios use fresh native signature-only, Reference-only and full
instances. One portable dataset requires 120 rows, 360 Boolean checks and 280
exactly classified negative warnings; one DD192 supplement requires 3/9/7.
`Read-Detached.ps1` binds the current seventeen-source/57-resource qualified runtime,
compiler export, owned Java process, exact captures and 23-column observations.
It executes twelve in-memory data/diagnostic rejection controls on every actual
dataset. It starts no native process and preserves the original generic warning
failure. See [the detached contract](CONTRACT.md#detached-capture-readback).

These corpora do not use the legacy EI120 batch denominator. Host checking of a
DD192 capture establishes cryptographic consistency of the supplied public
bytes; actual AndroidKeyStore origin must be established separately by the
Android producer. It establishes no signer trust, hardware backing, ART coverage
or complete detached-profile/release qualification.
Portable detached runs require an explicit public fixture declaration and SHA-256,
created from the seven freshly generated public test keys before either engine
creates signatures. The ordinal algorithm/body matrix remains static; public-key
hashes are fixed by that same declaration for the entire run. The source-only
workflow regenerates test keys and never imports an earlier execution approval.
See the v2 declaration and five-argument portable contract in CONTRACT.md.

## Same-document multiple-reference captures

`MultiReferenceOracleMain` validates29 portable captures with71 ordered direct References. Its PORTABLE29 mode takes a capture root, new output directory, mode, explicitly pinned seven-role public declaration and its SHA-256. Each capture contains only document.xml, public-key.x509 and targets.tsv. ANDROID_KEYSTORE1 takes the first three arguments over a separate K01 capture; device-key origin remains a separate Android gate.

The oracle independently checks SignatureValue, each Reference in declared order and the full signature. It evaluates115 portable scenario rows/513 booleans, with371 explicitly classified negative warnings expected; K01 has4rows/16booleans/13warnings. Original captures must emit zero warnings. These are required populations, not bundled execution results. `Read-MultiReference.ps1` binds the freshly qualified 17-source/57-resource runtime and actual native command, capture hashes, 14-column observations and exact diagnostic contexts. It preserves the original controller result. No trust, coverage or Android key-origin claim follows from host admission.

## Two-signature append oracle

The 17-source module includes AppendOracleMain, with PORTABLE17 and ANDROID_KEYSTORE1 modes. It accepts eight explicit application arguments: capture root, new output directory, mode, public fixture declaration and its SHA-256, old-source root, old-goldens manifest and its SHA-256. Public inputs are captured XML, SPKI keys and target declarations; private keys and the product are absent from this oracle.

The portable matrix requires 17 documents, 34 signatures, 66 ordered References, 204 rows, 804 native cryptographic Boolean observations, 204 independent old-signature preservation facts, 447 exactly classified negative warnings and 1089 closed resolver deliveries. The opaque supplement requires 1 document, 2 signatures, 4 References, 12 rows, 48 cryptographic observations, 12 preservation facts, 27 negative warnings and 66 resolver deliveries. Original cases permit zero warnings. The six frames are ORIGINAL,CONTENT_A_TAMPER,CONTENT_B_TAMPER,OLD_SIGNATURE_TAMPER,NEW_SIGNATURE_TAMPER,WRONG_RSA_SLOT. Wrong-key negatives use a same-width RSA slot; EC wrong-key behavior is outside this matrix. Parser, resolver and target-location controls remain separate.

These are required observations, not distributed execution approvals. Current module compile, full primary analysis and formatter gates must run after integration. Producer-admission adapters for the new Full append pool and actual Android parent receipts must be implemented and verified against their real contracts before admitting those datasets; this source addition does not create or imply those receipts.
