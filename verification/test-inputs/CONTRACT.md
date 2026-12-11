# Verification input and caller contract

These files define development tests, not an execution report or release approval.
All paths in the manifests are relative to the repository root. Original code and
synthetic fixtures use the repository's Apache-2.0 license. The imported ECDSA
fixtures retain their own upstream LICENSE.txt, NOTICE.txt and provenance.json.
No retained private keys, production data, machine paths or historical reports
are inputs to this tree.

## Compile against the Android artifact

`source-manifest.json` lists exactly 224 caller memberships covering 221 unique
source paths in seven pools. Compile with
the selected Kotlin compiler, language/API 2.4, JVM target 17, strict diagnostics and
warnings as errors, preserving the existing explicit-API/JSR305 policy. The public
pool of 13, enveloping pool of 8, detached pool of 24 and multireference pool of 34 must compile **without friend access**;
the internal 125, codec 10 and
engine 10 pools require explicit friendship to the exact Android AAR classes.jar.
Keep the public-only compilation as an independent gate even if Gradle also
compiles a combined development source set.

Every runtime must contain one exact product AAR classes.jar and the seven resolved
real Android implementation dependency JARs. The closed `legacy` profile contains
the existing four caller containers; each closed `enveloping`, `detached` or `multireference`
profile contains only its own isolated caller output. The paired-key loader belongs
to the engine, enveloping, detached and multireference compiler selections with exactly the same
source hash; those four outputs must never coexist in one process. Reject duplicate classes and
product shadowing within each selected profile. Do not
recompile product sources into that runtime, overlay old caller classes or use
SDK/API stub JARs for host XML/reporting code. Measure only product class payloads
and the approved eight maintained parser classes; test classes are not runtime
coverage ownership. Hash and origin/duplicate checks remain mandatory.

`XmlReferenceProbeAudit.kt` is a deliberately PENDING template. The local reviewed
auditor must generate a HASH_BOUND declaration for current source, AAR, callback
class and dependency bytes before the R70 workload can pass. Compile one
declaration per pool, replacing the template in generated build sources. Never
paste archived fingerprints into the template or accept PENDING as PASS.

## One registry for both engines

`registry.json` specifies 36 ordered groups and 2119 scoped case IDs per
engine. Case identity is `(group, id)`; IDs can recur in distinct groups. Its
status expectations are 2101 PASS, 14 explicit supplemental RAW FAIL, and host
EI167, EE092, DD192 and K01 NOT_EXECUTED. The historic `executableIdsPerEngine` field includes
those four explicit host NEX IDs; it does not imply their execution. The 12 named
OV NOT_EXECUTED rows are additional and excluded from the 2119 scoped IDs.
Each creation preservation workload includes 73 identified
rows and 144 nested mutation assertions: 288 nested assertions across the two
fixtures are not extra registry IDs.

Run the same inputs, operation order, providers, assertions, warning and negative
controls with IntelliJ and JaCoCo. Primary IntelliJ requires 95% lines and 90%
branches per owned module and aggregate. Preserve JaCoCo's actual counters and
failures for comparison. A supplemental known RAW conformance failure must never
be relabeled PASS. Missing, malformed, reordered or duplicate cases, promoted
trust/Android claims, an unexpected exit or missing report fail collection.

Arguments below are file-system paths resolved by the caller, not shell fragments.
Each collector runs in an owned fresh process and output directory. Most groups
emit their JSON on stdout. A captured report must come from that actual process.

| Registry argument mode/group | Arguments, in order |
|---|---|
| EMPTY or absent with empty arguments | none |
| FIXTURE_INPUTS_ROOT | `verification/test-inputs/signatures/inputs` |
| FIXTURE_INPUTS_ROOT_AND_INDEPENDENT_SUPPLEMENT_ROOT | preceding root, then its `supplement` subdirectory |
| SECURITY_SUPPLEMENT_INPUTS_ROOT | signatures inputs root plus `security-boundaries` |
| FOCUSED_PREFLIGHT_INPUTS_ROOT | signatures inputs root plus `focused-preflight` |
| CONSUMER_PROJECT_ROOT | `verification/test-inputs/signatures` (contains inputs and controls) |
| creation-preservation-BASE | `creation/BASE.xml`, fresh `observation.tsv` output |
| creation-preservation-PREFIX_SHADOW | `creation/PREFIX_SHADOW.xml`, fresh `observation.tsv` output |
| creation-boundary25 | `creation/BASE.xml`; typed wire is stdout |
| creation-key-preflight3 | fresh `observation.tsv` output |
| creation-cumulative4 | fresh, existing empty observations directory |
| public-gap12 | signatures inputs `fixtures/BASE_A2048/source.xml`, `fixtures/A2048.public.x509` |
| ecdsa-codec165 | fresh JSON report path, `ecdsa-interop` data directory |
| ecdsa-engine167 | fresh JSON report path, `ecdsa-interop` data directory |
| enveloping92 | this test-inputs root, a fresh output directory, the shared generated seven-key directory |
| detached192 | `detached/assets` under this root, a fresh output directory, the shared generated seven-key directory |
| multireference88 | `multireference` under this root, a fresh output directory, the shared generated seven-key directory |

Paths beginning `creation/` or `ecdsa-interop` in this table are relative to this
test-inputs directory. Each group's main class, population labels, exact ordered
IDs and expected native exit are in the registry. RAW150 intentionally exits 1
after writing its complete 150 rows; its exact terminal diagnostic and 14 expected
FAIL rows are independently checked. The golden RAW input contains fixed expected
rows, not a copied run header, loaded-class origin or historical approval.

The 33 original groups select `callerRuntimeProfile=legacy`; `enveloping92`
selects `callerRuntimeProfile=enveloping`, and `detached192` selects its isolated
`callerRuntimeProfile=detached`. The `multireference88` group selects its isolated `callerRuntimeProfile=multireference`. A Full collection requires 72 fresh
owned workload processes, 72 native traces, and 144 module receipts across the
two engines. Current product ownership is 154 source files and 317 core class
payloads; the maintained parser contributes eight class payloads, giving exactly
325 protected origins per workload. Source, class, and report identities remain
independent checks rather than inferred results.

The enveloping host adapter writes `observations.tsv`, `summary.txt`,
`paired-key-usage.tsv`, and 20 original XML/public-key pairs. It does not emit a
behavior JSON report on stdout. Admit a derived index only after the exact 92
wire IDs, 91 executed outcomes, EE092 `NEX_ANDROID_KEYSTORE`, shared key uses,
and all 40 captured file identities pass validation. Preserve typed rejection
codes, budget and cancellation observations. Require equivalent observations and
key identity across both engines without requiring stochastic ECDSA signature
bytes to match.


The detached adapter writes 192 ordered seven-column rows: ID, status, typed
observation, operation count, resolver-call count, nonnull-delivery count and
compound details. Its exact host totals are 191 PASS/DD192 NEX, 290 signature operations plus three separately witnessed negative resource-limit constructor checks (excluded from those operations),
125 callbacks and 118 deliveries. Forty original captures each retain XML,
public key, exact raw bytes and lexical URI: 160 portable files, plus the three
wire/summary/key-use files. `resource.bin` may be empty for the declared EMPTY
body; missing and empty remain distinct. The four raw bodies and two independent
signature templates are pinned public synthetic inputs, including the zero-byte
`detached/assets/detached/empty.bin`. No private keys or run outputs are distributed.

The 64 input controls and 244 protocol controls are separate gates. The detached
80-control protocol uses 15 index and 21 wire cases on each engine plus eight
paired-output cases; preserved mutations are revalidated without executing native
workloads. Native reporting still applies the same 95/90 primary gates without
changing JaCoCo comparison counters or hiding its misses.

## Shared generated keys and data

Before the five creation workloads, invoke
`kotlinxmlsigner.privatefixtures.creationfixture.DeterministicRsaFixtureProbe`
twice in separate fresh directories. Require byte-identical `common-data.tsv`
from the two actual processes, unchanged provider identity/order and successful
native/diagnostic controls before admitting it. Both engines receive the same
expected-data file/hash through the five `kxs.coverage.fixture.*` properties
listed per group. Recipe is group-specific; the engine label and fresh receipt
path are execution context, separate from common data. Key generation uses the
existing synthetic deterministic JCA fixture; private handles stay in memory.

Before either engine's 167-case collector, invoke
`kotlinxmlsigner.privatefixtures.ecengine.PairedFixtureGenerator` once with a
fresh build-output directory. It generates seven synthetic key pairs and a
`SYNTHETIC-KEYS.tsv` manifest. These generated test-only private files must stay in
ignored build output; they are never product key export or repository fixtures.
Set `kxs.ecengine.pairedFixtureRoot` to the same directory for both engines.
The enveloping host adapter receives that same directory as its third argument;
its isolated paired-key loader must use the same seven assessed keys and order.
Validate all 14 file hashes, the seven manifest rows and the registry's exact use
order. Require each collector's `paired-key-usage.tsv` to match it. Do not print
PKCS8/base64 private bytes, change providers globally or force an ECDSA nonce.

The engine collector writes 120 XML/public-key pairs (240 files) under `generated`
next to its report. Match 120 public keys and the same seven uses across engines;
the 12 RSA XML/signature outputs are deterministic. Record actual ECDSA output
hashes; 108 ECDSA signature pairs can differ naturally. Do not attribute any
remaining stochastic coverage difference solely to an engine. Independent
SignedInfo fixtures do not prove these generated full XML documents or references.

## Validators and controls

Dot-source `validators/Initialize.ps1 -ProjectRoot <root>` before using
`ValidateReport`, passing the current local R70 report via `-ReferenceAuditReport`
and the generated seven-key assessment via `-PairedFixtureAssessment` when needed.
The latter contains `manifest={path,sha256}`, `expectedUseOrder`, and seven `keys`
records with id/publicKey path and hash. They must describe actual new generator
outputs; no private historical assessment is distributed here.
The runner also binds the generated public fixture declaration and the exact
policy helper by path, length and SHA-256 before loading the policy. This public
declaration remains separate from private synthetic key files and actual native
receipts; it provides no execution, trust or release approval by itself.

The original creation wire checks, exact ECDSA rows and bounded output capture
checks are preserved in `validators`. Creation indexes are derived only after
actual native wires pass; they cannot replace those wires. Integration supplies
owned native process receipts and hashes. `Test-EcdsaProtocol.ps1` reads fresh
`reports/<engine>/<group>.json` under its OutputRoot and exercises the same 19
transport cases per label (38 invocations). `Test-Raw150Protocol.ps1` requires
fresh RAW process/report outputs and exercises 12 terminal controls per label.
Their matrices and the existing 17 reporter controls are in `matrices`. These
IO-only negative tests receive no cryptographic-case or coverage credit. Existing
compiled coverage-integrity checks and native artifact/origin controls are
separate mandatory gates.

## Android and interoperability boundaries

The six common engine sources work with an explicit Android/JCA EngineFixtures
adapter; the host EngineFixtures/PairedFixtureKeys pair must be excluded from that
Android selection. Do not compile duplicate FQNs. Android reuses the codec sources
except its host main; the consumer supplies assets and worker dispatchers. Keep
API 30/37, debug/R8, Keystore, Main/cancellation and capture identity controls
separate from host measurements. Host EI167 stays NOT_EXECUTED.
The enveloping six-source common matrix also retains a separate Android adapter;
host EE092 stays NOT_EXECUTED. The detached Android selection uses the 21 common
sources and its explicit platform adapters, excluding both host entry/recorder
sources and the host key loader; host DD192 stays NOT_EXECUTED. Host coverage cannot
promote any opaque-key case to Android execution or establish hardware-backed key
security.

The 18 Microsoft/Oracle fixtures are pinned to Apache Santuario xmlsec-4.0.4.
Their 72 derived blobs contain canonical SignedInfo, public keys and public
signatures only. Original XML is retained byte-for-byte with upstream provenance.
The Microsoft legacy public-key coordinate adapter is explicit in provenance;
it does not rewrite XML or implement ASN.1/cryptographic primitives. Positive
SignatureValue and first-octet mutation checks do not assess full references,
signer trust, revocation, time or profiles. Retain those boundaries in reports.


## Multi-reference collection contract

Current source curation has 224 memberships/221 unique paths/seven pools. The new
no-friend pool has 33 shared/host source files plus the existing identical loader;
only 29 sources are shared with future Android adapters. Global curation includes
564 files, public data 308 files and the runner recipe retains 10 members. Generated
receipts, private fixture keys and execution decisions remain outside this corpus.

`multireference 88` preserves all-valid reference admission and a single explicit
coverage witness: it cannot assemble a payload from a union of references. E11
retains valid SignatureValue, NOT_EVALUATED integrity after the cumulative
canonical limit, a typed reference failure and no payload. No quota or expected
state is chosen by measuring output from the candidate under test.

One engine's wire has 89 ordered rows(88 PASS +K01 hostNEX),143 public operation
attempts plus two constructor checks,29 capture directories and 71 ordered references.
Its 91 public files include XML/SPKI/target-declaration triples and four wire/fixture
records. Fifty identical IO protocol categories apply to the two engines, preserving
all 194 earlier categories. The 64 input controls bind the current generated inputs and
test implementation. A build or a synthetic IO preflight supplies no native,
coverage, independent oracle or Android acceptance.
