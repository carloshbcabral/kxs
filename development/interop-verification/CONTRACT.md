# Local manifest contracts

All JSON is UTF-8. A file record is `{ "path": "...", "bytes": 123,
"sha256": "<64 lowercase hexadecimal digits>" }`. File paths resolve relative
to the containing JSON file unless absolute. Capture names and compiled resource
paths always use `/`, are relative, and cannot contain `..`, drive prefixes or
duplicates. Nothing in a source manifest is proof of a prior machine's acceptance.

## Runtime export: `kxs-independent-interop-runtime-v1`

Required fields:

- `schema`, `entryClass` =
  `kotlinxmlsigner.laboratory.ecdsainterop.CreationReceipts`;
- `java`: current host JDK executable record;
- `classesDirectory`: locally compiled oracle root;
- `resources`: all 57 file records, paths relative to `classesDirectory`. Only
  oracle package `.class` files and one `META-INF/*.kotlin_module` are allowed;
- `sources`: seventeen records, with paths relative to this source package root;
- `sourceFingerprint`, `classesFingerprint`: SHA-256 over UTF-8 records sorted
  by ordinal path, each `path<TAB>sha256<LF>`, including the final LF;
- `dependencies`: exactly the two records from `dependencies.json`, each with
  its exact `coordinate`. Identity is established by checksum, not JAR basename;
- `quality`: records named `compile`, `primary`, `format`;
- `productDependency`: false; `friendFlags`: empty array.

Each quality receipt uses schema `kxs-independent-interop-quality-v1`, matching
`gate`, `passed: true`, `nativeExit: 0`, `enabledWarnings: []`, `findings: 0`, and
the same `sourceFingerprint` and `classesFingerprint`. These are local build
exports over actual successful native gates, never manually invented assertions.
Keep original commands, process terminals, reports and tool/dependency bindings
beside the exported receipts. A build failure prevents export and execution.
Compilation, full primary analysis and formatter checks remain separate gates.

## Capture index: `kxs-independent-interop-capture-index-v1`

Required fields: `schema`, `id` (1–80 lowercase letters/digits/`.`/`_`/`-`, starting
with a letter/digit), `origin` (`HOST` or `ANDROID`), `files`, `provenance`.
`files` contains exactly 240 records with an additional `name`: every
`EI001/document.xml`, `EI001/public-key.x509`, …, `EI120/public-key.x509`, each
1–65, 536 bytes. No private key input is accepted. Algorithms come from the
predeclared matrix, never a fallback inferred from a key or failed algorithm.

For `ANDROID`, use `New-AndroidIndex.ps1`. `provenance` has `cell`, `cellResult`,
`inputBindings`, `reports` and `zip` records from the fresh public Android
consumer. Admission checks the real report/ZIP against instrumentation stdout,
the matching current prepared inputs/APK and ten successful owned native child
terminals. It reuses the Android report validator rather than implementing a
second device oracle. The result remains host-side verification of Android bytes.

For `HOST`, `provenance.producerReceipt` points to a fresh producer export with:

- schema `kxs-independent-interop-host-capture-v1`;
- `passed: true`, `actualExecution: true`, `signingRecreated: false`;
- `nativeTerminal`: real host producer terminal;
- `productArtifact` and `sourceManifest`: bound exact producer artifact/source;
- `files`: the exact same 240 names, byte lengths and hashes captured by that run.

The terminal schema is `kxs-owned-process-v1` (also used by the Android consumer):
`passed: true`, `nativeExit: 0`, `timedOut: false`, `warnings: []`,
`unexpectedStderr: []`, positive `pid` and `processStartTicksUtc`, plus
`stdout`/`stderr` file records. Preserve the actual process evidence; export cannot
turn a skipped, unsupported or failed run into a successful capture. The host
producer must capture the original operation output and public key in the same
run, without subsequent signing or document reconstruction.

The existing matched collector has a separate explicit adapter,
`tooling/verification-build/Interop-HostCapture.ps1`. Its derived receipt schema
`kxs-independent-interop-host-collection-capture-v1` binds the original collector
launch/result/stdout/stderr, actual capture index, report, current input manifest
and successful collection IO assessment. It validates the real PID plus launch
UTC identity and preserves the original parent controller exit/reconciliation.
It never fabricates a replacement native terminal or process-start timestamp.
Use `Interop-HostIndex.ps1` to derive an index from those actual records. EI167
remains host NEX; capture admission covers only EI001–EI120 and their public bytes.

## Dataset binding and native wire protocol

`Prepare-Dataset` emits `kxs-independent-interop-dataset-v1`, with 120 ordered
`rows`, all original file records, the capture admission records, matrix/package
records and the `inputList` record. The prepared state is `NEX`. It copies no
original input. XML inspection for digest binding disables DTD and external XML
resolution; verification remains Santuario's responsibility.

`inputs.tsv` has 120 lines, each nine Base64-encoded UTF-8 fields separated by
literal TAB: ID, explicit key algorithm, signature URI, canonicalization URI,
reference URI, XML path, public-key path, XML SHA-256, public-key SHA-256.

The standalone main accepts this one TSV path. Stdout is exactly
`PARSER_CONTROLS_PASS`, 360 lines, then `PROVIDERS_UNCHANGED`. Each row has thirteen
Base64 UTF-8 TAB fields: ID, scenario, SignatureValue state, signature exception,
Reference state, Reference exception, complete state, complete exception,
original XML hash, public-key hash, canonical SignedInfo hash, raw signature hash,
phase. Only the exact expected Boolean state with empty exception and
`NATIVE_OBSERVATION` phase passes. Preparation exceptions produce explicit rows.

Stderr retains `ORACLE_CASE_BEGIN/END` contexts and all native logger output.
`Validate-Observation.ps1` is the executable diagnostic contract. Payload tamper
requires six exact digest mismatch messages, SignedInfo tamper one exact invalid
signature message, and each original none: 840 negative diagnostics total.
Startup warnings, unknown contexts and missing diagnostics fail. Unlike a prior
machine-specific launch, the portable runner clears `JAVA_TOOL_OPTIONS`; it does
not accept a personal startup notification as a generic stderr exception.

## Batch: `kxs-independent-interop-batch-v1`

Fields: `schema`, `runtime` file record, `datasets` array of one to five file
records, each additionally containing the unique bound dataset `id`. The runtime
is shared unchanged; each dataset is admitted and checked individually. A batch
result never supplies ART execution, trust, coverage or release qualification.

## Detached capture readback

Use `kotlinxmlsigner.laboratory.ecdsainterop.DetachedOracleMain` with the actual
capture root, a new observation output directory and the case-sensitive mode.
`PORTABLE40` additionally requires the public fixture declaration path and its
explicit lowercase SHA-256: five application arguments, ten logical JVM arguments.
`ANDROID_KEYSTORE1` requires exactly three application/eight logical JVM arguments;
its device-specific key is outside the portable fixture. The only Java classpath
is the current qualified classes directory and the two pinned runtime JARs. The
owning process controller must preserve its actual executable, PID, launch,
argument file, exit, duration and complete stdout/stderr.

Portable capture roots contain only DD001–DD040 directories, four public files
each: `document.xml`, `public-key.x509`, `resource.bin`, `reference-uri.txt`.
Opaque roots contain only DD192 with those four files. The URI file is exactly
24 ASCII octets for `urn:kxs:detached:payload`, without BOM or newline. Only
`resource.bin` can be empty. Portable recipes use the predeclared seven-key fixture's
public roles; DD192 is RSA-2048 with ALL256 bytes and a device-specific public
key, outside portable-key equality. Source and payload hashes are explicit in
the qualified sources and current input bindings, never inferred from XML.

The 23 plain UTF-8 TAB columns, with no header, are: ID; scenario; SignatureValue,
Reference and full Boolean results; SignatureMethod; key algorithm; named curve;
original resource byte count; Reference URI; XML, public-key, resource and URI-file
SHA-256; declared SHA-256 Reference digest in hex; scenario resource SHA-256;
canonical SignedInfo SHA-256; decoded SignatureValue SHA-256; resolver claim and
delivery counts; delivered-byte total; comma-separated delivery SHA-256 values;
resolver rejection count. All original/captured hashes and digest repetitions
must agree with the independently declared raw-byte recipe and actual files.

Rows are in ID order, then ORIGINAL, PAYLOAD_TAMPER, SIGNED_INFO_TAMPER. Their
native Boolean triples are true/true/true, true/false/false, false/true/false;
deliveries are 2/2/1. Empty-body tampering supplies byte 01; otherwise the first
byte is XORed with 01. SignedInfo tampering leaves the Reference untouched.
Each of the three checks uses a fresh native instance and an always-claiming
per-signature resolver. Unknown identifiers throw without global fallback.
No resource is parsed as XML or retrieved by URI.

The TSV accepts uniform LF or CRLF, requires its final newline and rejects blank
or mixed rows. Exact original UTF-8 bytes are hashed without normalization.
Stdout contains exactly the closed-resolver five-negative-control marker and the
mode/count/provider completion marker. Stderr retains one exact selected socket
startup notice, ordered case begin/end markers, and one proper logger header for
each of 280 portable or 7 opaque expected warning lines. VM LF and Java CRLF are
valid in that native stream; blank lines, unpaired headers, unknown contexts and
positive warnings fail. Both repeated actual-digest warnings must equal the
independently computed raw tamper digest. Do not silence or rewrite native logs.

After the actual native run, invoke the IO-only reader from the repository root:

```powershell
pwsh -NoProfile -File development/interop-verification/tools/Read-Detached.ps1 `
  -Mode PORTABLE40 -CaptureRoot <actual-portable-root> `
  -ObservationDirectory <actual-oracle-output> -ControllerDirectory <owned-controller> `
  -CompilerInputs <current-compiler-export.json> -ExpectedCompilerInputsSha256 <sha256> `
  -RuntimeManifest <current-qualified-runtime.json> -ExpectedRuntimeManifestSha256 <sha256> `
  -ExpectedNativeResultSha256 <sha256> -SocketDirectory <selected-socket-directory> `
  -OutputDirectory development/interop-verification/build/detached-readback-001
```

The reader preserves native0 and original generic passed=false, then separately
classifies the exact expected negative diagnostics. It rechecks all source,
resource, dependency, quality, launch, argument, stream and capture bindings
before issuing a new assessment. Its twelve controls mutate in-memory copies of
the actual rows/diagnostics: missing/duplicate/unknown rows, captured hash, wrong
Boolean, extra/missing warning, expected digest, unknown context, absent provider
marker, observation hash and disagreement between repeated actual digests. They
produce no native workload, cryptographic case or rewritten process receipt.

`ANDROID_KEYSTORE1` remains host cryptographic checking of actual DD192 capture
bytes. Its reader explicitly does not attest Android key origin; retain the
matching instrumentation/APK/device/capture evidence separately. Neither mode
establishes certificate trust, profile completeness, ART coverage or release
readiness. A missing dataset, native exception, failed control or unmatched
binding cannot be turned into acceptance by reducing a population or reusing an
old EI/EE execution.
## Detached public fixture declaration v2

`tools/Detached-PublicFixture.ps1` projects only the original synthetic key
manifest and seven public X.509 files into `public-fixture-declaration.tsv`.
It does not open PKCS8 files, XML captures, native results or approval records.
Fresh `Generate-Fixtures` produces it after key generation and before creation;
runner inputs freeze its file hash and the policy source hash before Full starts.
The original generated seven-key private files remain ignored and unexported.

The declaration is at most16384 ASCII bytes, LF-only with one terminal newline,
exactly nine lines and no empty/duplicate/unknown roles. Line1 is
`kxs-detached-public-fixture-v2`. Line2 is
`sourceSyntheticManifestSha256<TAB><64 lowercase hex>`. The following seven rows
use the fixed order EC_256_01, EC_384_01, EC_521_01, RSA_2048_01, EC_256_02,
RSA_2048_02, EC_256_03. Each has exactly seven TAB fields: role, algorithm, bits,
curve (secp256r1/secp384r1/secp521r1 or NONE for RSA), public SPKI byte length,
SHA-256 and canonical Base64 SPKI. All seven public-key hashes must be distinct.
There are no private bytes, paths, success flags, signatures or capture-derived
expectations in this data format. The native oracle decodes and validates all
seven algorithm/size/curve parameter sets with the existing JCA APIs before
creating its output directory; the PowerShell helper validates the closed data
shape, byte/hash/Base64 identities and declared recipes. A data declaration does
not establish signer trust or substitute for an actual native producer/consumer.

The detached native summary now uses
`kxs-independent-detached-oracle-assessment-v2` and exactly26 fields, adding
`publicFixtureDeclarationSha256`; the opaque mode must report
`NOT_APPLICABLE_DEVICE_KEY`. The reader requires the same explicit portable
path/hash and binds them to the real ten-argument launch and native summary.
No old three-argument portable invocation or schema-v1 summary is silently
accepted. The23 observation columns, original160/opaque4 capture files, three
scenarios, 360/9 Boolean checks and280/7 expected warnings remain unchanged.
Historical native output retains its original schema and source bindings.

## Multiple-reference oracle: kxs-independent-multireference-oracle-v1

The qualified runtime has17 sources/57 resources/2 dependencies. Existing enveloped, enveloping and detached capture schemas and entrypoints are unchanged. Multiple-reference captures use document.xml, public-key.x509 and targets.tsv only; declared recipe, target order, paths and expanded names must match before XML verification. PORTABLE29 supplies an explicit pinned public fixture declaration; ANDROID_KEYSTORE1 has a separate device SPKI and no portable declaration.

There are29 portable documents/71 References. Scenario order is ORIGINAL,FIRST_TARGET_TAMPER,LAST_TARGET_TAMPER,SIGNED_INFO_TAMPER; A22 omits the duplicate LAST scenario. There are115 rows/513 independent booleans, with371 expected negative warnings. K01 has4rows/16booleans/13warnings. A per-signature claim-all resolver rejects every undeclared URI instead of delegating to global defaults. The original capture files remain unmodified.

The14 TSV columns are ID;scenario;SignatureValue boolean;ordered Reference boolean CSV;full boolean;SignatureMethod;original XML SHA-256;SPKI SHA-256;targets SHA-256;ordered URI CSV;original digest base64 CSV;transformed digest base64 CSV;canonical SignedInfo SHA-256;SignatureValue SHA-256. LF and uniform CRLF are admitted with exact bytes hashed; mixed/blank rows fail. Original warnings must be zero; payload mutations require exactly six correlated Reference warnings; SignedInfo mutation exactly one signature warning. Exceptions are not accepted as false booleans. Eight closed resolver and two parser rejection controls are separate from product cases. Any actual-native mismatch blocks admission without rewriting the original Common result.

The multiple-reference diagnostic stream permits exactly one bound VM startup notice, followed by a uniformly terminated nonblank logger/context stream. Existing uniform LF and uniform CRLF forms remain accepted. On the selected Windows JDK the one startup notice ends with LF and all subsequent lines with CRLF; that exact split is also accepted. A CRLF startup followed by LF-only diagnostics, mixed endings within the remaining stream, extra notices, blank lines or unaccounted diagnostics are rejected. All original bytes and 371/13 diagnostic classifications remain bound without normalization or native-result rewriting.

## Two-signature append oracle

The 17-source module includes AppendOracleMain, with PORTABLE17 and ANDROID_KEYSTORE1 modes. It accepts eight explicit application arguments: capture root, new output directory, mode, public fixture declaration and its SHA-256, old-source root, old-goldens manifest and its SHA-256. Public inputs are captured XML, SPKI keys and target declarations; private keys and the product are absent from this oracle.

The portable matrix requires 17 documents, 34 signatures, 66 ordered References, 204 rows, 804 native cryptographic Boolean observations, 204 independent old-signature preservation facts, 447 exactly classified negative warnings and 1089 closed resolver deliveries. The opaque supplement requires 1 document, 2 signatures, 4 References, 12 rows, 48 cryptographic observations, 12 preservation facts, 27 negative warnings and 66 resolver deliveries. Original cases permit zero warnings. The six frames are ORIGINAL,CONTENT_A_TAMPER,CONTENT_B_TAMPER,OLD_SIGNATURE_TAMPER,NEW_SIGNATURE_TAMPER,WRONG_RSA_SLOT. Wrong-key negatives use a same-width RSA slot; EC wrong-key behavior is outside this matrix. Parser, resolver and target-location controls remain separate.

These are required observations, not distributed execution approvals. Current module compile, full primary analysis and formatter gates must run after integration. Producer-admission adapters for the new Full append pool and actual Android parent receipts must be implemented and verified against their real contracts before admitting those datasets; this source addition does not create or imply those receipts.
