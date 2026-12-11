# Portable host verification collector

Development-only PowerShell 7.6 tooling. It executes the existing shared registry
against an Android artifact; it does not add a product JVM target, compile product
or caller sources, change providers, select dependencies, publish artifacts or
evaluate coverage thresholds. Original project code is Apache-2.0; see the root
LICENSE. The process, argument-file and collector adapters preserve the existing
finite protocols with explicit generated inputs instead of machine-local paths.

## Entry points

```powershell
pwsh -NoLogo -NoProfile -File tooling/verification-runner/Run.ps1 `
  -Inputs <generated-manifest.json> -ExpectedInputSha256 <sha256> -Phase Preflight

pwsh -NoLogo -NoProfile -File tooling/verification-runner/Test-Inputs.ps1 `
  -Inputs <generated-manifest.json> -ExpectedInputSha256 <sha256> -OutputRoot <fresh-controls-directory>

pwsh -NoLogo -NoProfile -File tooling/verification-runner/Run.ps1 `
  -Inputs <generated-manifest.json> -ExpectedInputSha256 <sha256> -Phase Full -InputControls <current-controls-result.json> -ExpectedInputControlsSha256 <controls-sha256>
```

Preflight is the default and starts no child process. Pilot is optional and runs
three explicitly selected groups per engine; it is never automatic and is not a
prerequisite for Full. Full runs 36 groups on each engine, producing 72 fresh
native traces and 144 core/patch module receipts. Each attempt writes to
`outputRoot/<phase>/attempt-001` (or explicit `-Attempt attempt-NNN`). Existing
output is preserved and rejected. Pilot and Full traces are never combined.

`Test-Inputs.ps1` preserves the 14 input/origin guard scenarios: valid scope,
missing/extra/changed caller resource, changed/missing source, missing measured
class, LF tuple transport, missing/reordered/changed/duplicate origin tuple,
stale R70 binding, and changed security subject. It additionally checks 24 primary
analysis mutations: duplicate pool, source path/hash/size, product, friend access,
all four configuration records, native flags/diagnostics/hash, installation,
report findings (including prefixed XML), DTD/root/report substitution/hash and
argument configuration. Twenty-six additional closed-profile controls cover the isolated
enveloping, detached and multireference pools and their no-friend policies. These 64 IO controls (14 + 24 + 26)
receive no product behavior or coverage credit and launch no JVM. The original
14 control IDs remain; the shared registry now enumerates 2119 scoped case IDs.

## Generated manifest

`Export-Inputs.ps1` produces this manifest using only file IO. Its required
parameters are ArtifactManifest, CallerManifest, CompileReceipts (seven paths),
PrimaryReceipts (seven paths), OriginInputs, R70Report, CreationProbeDirectories (two paths),
PairedFixtureDirectory, PairedFixtureAssessment, OutputRoot, JdkHome,
SocketDirectory, IdentityDirectory and OutputPath. DeadlineSeconds defaults to 120.
The destination must be new; missing or changed files fail instead of producing
placeholder approvals. Run Preflight separately after export.

ArtifactManifest is `kxs-android-consumer-artifacts-v1`: product comes from
artifacts.classesJar, and the seven runtime JARs come from
runtimeLibraries[].implementation, after checking each original producer file.
CallerManifest is `kxs-packaged-caller-inputs-v1`, with productJar, agents and seven
pools containing name/kind/path/resources/sourceInputs/friend/taskPath/analysisClasspath.
Its runtimeProfiles select the existing four pools for `legacy` and only the
isolated `enveloping`, `detached` or `multireference` pool for the matching profile. OriginInputs
is the actual `local-runtime-origin-construction-v1` result, including passed native
compile/JAR/manifest/positive-and-wrong-hash controls, originAgent, resourceManifest,
measuredClasses and the original inputs/producer binding.

Each CreationProbeDirectory contains `data/common-data.tsv`,
`data/process.properties` and the real owned `java/result.json`. The data directory
does not exist until the Java fixture probe creates it. IdentityDirectory contains
`core.identity` and `vendor.identity`. The exporter does not search for agents:
CallerManifest.agents supplies Gradle-resolved INTELLIJ and the effective JACOCO
runtime agent, whose Premain metadata is checked by the producer.

Schema: `verification-runner-inputs-v1`. The producer resolves all paths; a file
row is `{path, bytes, sha256}`, with an absolute path, positive byte count and
lowercase SHA-256. No local installation path is embedded in this recipe.

| Field | Contract |
|---|---|
| repositoryRoot, outputRoot | Absolute repository and fresh generated-output roots |
| java | Selected JDK java executable file row |
| socketDirectory | Existing absolute short directory without whitespace; supplies the sole JAVA_TOOL_OPTIONS socket argument |
| deadlineSeconds | Owned child deadline, 10 through 600 seconds |
| registry | File row for verification/test-inputs/registry.json |
| testInputs | File row for verification/test-inputs/curation-manifest.json |
| runnerRecipe | File row for this directory's recipe-manifest.json |
| warningsPolicy | File row for the shared strict runtime/compiler warning expression |
| productJar | Actual Android AAR classes.jar file row, 317 class payloads |
| runtimeJars | Exactly seven real implementation dependency JAR rows; no Android/API stubs |
| callerPools | Seven records named internal, public, ecdsa-codec, ecdsa-engine-paired, enveloping, detached, multireference, each with kind DIRECTORY or JAR, absolute path, resources containing resource/bytes/sha256; JAR records also have file-row identity |
| callerRuntimeProfiles | Closed legacy profile with the first four pools and isolated enveloping/detached/multireference profiles, each with only its matching pool; select exactly the registry group's callerRuntimeProfile |
| measuredClasses | Exactly 325 unique relativePath/sha256 records: 317 product and eight maintained parser classes |
| resourceManifest | File row for 325 ordered resource TAB hash TAB Java-origin-URI tuples |
| originAgent | Fresh origin-checking Java agent file row, matching the generated resource manifest |
| agents | INTELLIJ and JACOCO file rows |
| identities | core and vendor file rows for the existing coverage-identity-v1 reporters |
| compileReceipts | Seven current pool receipt file rows, described below |
| primaryReceipts | Exactly seven current maintained analyzer receipt file rows, one for each compiled pool |
| currentR70Report | Current local 70-case behavior report file row with all five reviewed HASH_BOUND fingerprints |
| creationSharedData | Common-data file row plus probes[2], each containing processReceipt/data/context file rows from distinct actual successful fixture probe processes |
| pairedFixture | root plus assessment, generated publicFixtureDeclaration and exact publicFixturePolicy file rows describing the actual seven generated synthetic pairs; policy identity/path is checked before loading |

Pool compile receipt scope is `GRADLE_KGP_POOL`. Each pool records its actual
task outcome from the Gradle controller. Each receipt identifies pool, taskPath,
taskOutcome (EXECUTED or UP_TO_DATE), controllerReceipt/controllerLog file rows,
sourceInputs file rows, outputs resource/bytes/sha256, productJar file row, friend
boolean, passed, nativeExit, exited, timedOut and warnings. Public, enveloping and detached
have no friend access; the other three pools have explicit product friendship. Sources must match the
curated pool; the generated HASH_BOUND declaration replaces the PENDING template
in the internal pool. Runtime outputs must match their actual compiler receipt.
Analyzer receipts must identify the same six distinct pools, product and friend
access as compilation. Each source path/hash/byte count must equal the compiled
source set, including the generated R70 declaration. The receipt must bind actual
nativeProcess, analyzerInstallation, configuration.source/derived/manifest/policy
and report file records. Their current bytes are checked independently of success
flags. The canonical configuration must match its current explicit rule policy.
Each pool binds its actual analysisClasspath. Legacy pools retain the existing
analysis classpath; enveloping and detached receive only the product and seven runtime JARs.
The shared paired-key loader is compiled into three isolated pools with identical
source bytes; those outputs never coexist in one process. Duplicate classes and
product shadowing remain rejected within each selected runtime profile.

The actual native result requires passed/exited, nativeExit zero, no timeout,
warnings or resolution diagnostics. Actual XML is parsed with DTD processing
prohibited and no resolver; checkstyle LocalName and zero findings in any
namespace are mandatory. The argument file and adjacent native launch.json must
bind those source, product, configuration, installation, JDK and report inputs.
Receipts describe actual Detekt processes; they do not infer success from the
presence of four files or an empty declared finding count.

The seven-key assessment uses passed/nativeExit/syntheticPrivateMaterialOnly,
keyPairs=7, keyFiles=14, keyMaterialOnStdout=false, noGlobalProviderOrRngChange=true,
productMethodsExecuted=false, manifest file row, expectedUseOrder and seven keys
with id/publicKey/syntheticPrivateKey file rows. It must describe new generator
outputs, never repository key material or historical receipts. The creation
probes' stdout/context/common bytes are independently checked before collection.
The generated public fixture declaration is retained outside the key directory;
it contains public role/algorithm/SPKI data. It does not replace the actual
generator, private synthetic fixture, compilation or owned process evidence.

## Integrity and output

Every admitted file and caller resource is checked before and between processes.
Callers cannot shadow measured product classes or each other. Actual product and
patch class payloads are checked in the runtime containers. The origin agent's
314 output rows must match resource/hash/URI tuples exactly, in order; CRLF/LF
transport does not change tuple identity. No URI spelling is normalized.

Each process is represented by an owned Process handle, bounded deadline,
captured stdout/stderr, launch record and native result. The helper only stops
that handle if its deadline expires. Arguments use the existing bounded printable
ASCII JDK argument-file profile, including quoting for spaces. Ambient
JDK_JAVA_OPTIONS and _JAVA_OPTIONS are removed; warnings remain blocking.

The collector validates actual JSON/wires, creation common-data PID/recipe/context,
240 generated XML/public-key files per engine and paired key use. ECDSA output
bytes remain naturally nondeterministic; RSA outputs must match. The enveloping
group adds 92 exact wire IDs and 20 original XML/public-key pairs per engine,
with 91 executed host cases and EE092 NEX. Full runs 244 protocol controls:
38 ECDSA, 24 RAW terminal, 52 enveloping, 80 detached and 50 multireference checks against its fresh reports. RAW's
14 known supplemental FAIL, 12 additional OV NEX and host EI167/EE092/DD192/K01 NEX remain
explicit. Collection success is separate from all capabilities passing.

The detached group has 192 ordered seven-column observations, 191 host PASS and
DD192 NEX, with exactly 290 signature operations, 125 resolver calls and 118 deliveries. Three explicit negative resource-limit constructor checks are separately witnessed in DD170 details and excluded from signature-operation counts.
Each engine retains 40 original captures with XML, public key, raw `resource.bin`
and exact `reference-uri.txt`, plus three wire files: 163 files in total. A present
empty resource remains distinct from a missing file or null resolution. The
readers admit its zero bytes only with the declared body, SHA-256 and validated
capture/control provenance; generic executable, manifest and receipt rows remain
nonempty. The shared matrix and capture identities are independently checked.

Reporters, the native integrity controls for both engines, numeric thresholds,
independent full-XML interoperation, Android execution and release admission are
separate stages. This runner never promotes those stages to PASS. See
verification/test-inputs/CONTRACT.md for the full caller/data contract.
# Owned Full completion and historical readback

New input exports include `processIdentityHelper`, bound by path, length and SHA-256
to `tooling/verification-build/Read-CollectionIdentity.ps1`. Workload identities
are the actual PID and recorded launch UTC pair. A reused numeric PID with a
different launch time is valid; a repeated pair is rejected. This helper remains
separate from the runner recipe's relative file allowlist.

Use `tooling/verification-build/Run-Collection.ps1 -Mode IO` for the new manifest's
IO preflight and `-Mode Normal` for an explicitly requested Full execution:

```powershell
& ./tooling/verification-build/Run-Collection.ps1 `
  -Inputs $newInputs -ExpectedInputSha256 $newInputsSha256 `
  -OutputDirectory $freshControllerDirectory -Attempt attempt-001 -Mode IO -InputControls $currentControls -ExpectedInputControlsSha256 $currentControlsSha256
# Use a different fresh controller directory when executing:
& ./tooling/verification-build/Run-Collection.ps1 `
  -Inputs $newInputs -ExpectedInputSha256 $newInputsSha256 `
  -OutputDirectory $anotherFreshControllerDirectory -Attempt attempt-001 -Mode Normal
```

The wrapper records its invocation before starting the owned PowerShell child
through `Common.ps1`. `Run.ps1` writes a workload completion assessment while
parent admission is pending. `Read-Collection.ps1 -Mode Normal -ParentDirectory`
then revalidates the Full36 artifacts and the actual parent's exit 0, launch
arguments, inputs, attempt, executable, script and logs before writing a separate
`assessment-owned.json`. A completion marker cannot override a genuine failure.
No parent receipt or timestamp is reconstructed. This normal execution path
requires its own actual execution evidence; IO controls do not qualify it.

Historical reconciliation remains explicit: `Read-Collection.ps1 -Mode IO`
requires the original controller observation and preserves its exit 1. After
retiring live tool bytes, pass both `-SourceArchive $admissionPath` and
`-ExpectedSourceArchiveSha256 $admissionSha256`. Only the admission's exact 17
tool-source or recipe path/hash/length pairs can resolve to archived identical
bytes. Product sources, classes, fixtures, logs, receipts, analysis configuration
and warning policy always use their original paths. No old manifest or artifact
is rewritten. New normal execution has no archive fallback.

`Report-Coverage.ps1` accepts `-CollectionMode Normal` with the owned assessment,
or explicit `-CollectionMode IO` with the original reconciled assessment and the
same archive pair when necessary. Its existing `-Mode Preflight|Execute` still
selects IO-only validation or actual reporters. It retains the original
controller exit value, rechecks bindings before and after reporting, and never
replays workloads to repair a readback failure.

`Test-CollectionAdmission.ps1` exercises three synthetic parent-admission cases
and nine archive controls using a pinned existing admission. It reuses the five
existing process identity controls only when the helper bytes still match the
bound assessment. These controls start no native process and grant no coverage
or normal Full execution credit.



The `multireference 88` group adds the same 88 shared cases to both engines, plus
explicit host-only K01 `NOT_EXECUTED_PLATFORM_CAPABILITY`. Registry totals are
2119 =2101 PASS +14 preserved raw FAIL +4 host NEX; pending OV12 stays separate.
Its isolated `multireference` profile loads only the seventh pool, actual Android
AAR product and seven runtime implementations. Legacy retains four pools;
enveloping, detached and multireference each retain one separate no-friend pool.
The shared key-loader source is identical across four memberships and never co-loads.

The new group attempts 70 creations/73 verifications and two separately counted
constructor checks, emitting 29 portable documents/71 ordered references. Both
engines run the same 50 new IO protocol categories, added to 194 existing categories
for 244 total. These source contracts do not assert successful native execution,
coverage, independent interoperability or Android qualification.

Full now requires `-InputControls` and `-ExpectedInputControlsSha 256` in both
the owned parent wrapper and its child. Test-Inputs writes the current input and
implementation identities after all 64 cases pass. Parent invocation, freeze,
collector assessment, Normal readback and reporters reopen that receipt and the
exact source/recipe; the receipt is outside runner-inputs to avoid a hash cycle.
Pilot/Preflight do not acquire Full approval from an absent proof.
