# Evidence protocol verification inputs

This directory defines the shared **822-case host contract** for both IntelliJ and
JaCoCo instrumentation. It is reusable development input, not an execution report.
The twenty-three corpus contracts preserve the existing case IDs, order, operations,
expected semantic outcomes and exact serialized observations. Rejection rows may
return a structured rejection name rather than `MATCH`; the expected rows retain
that distinction. No test is added by vector export, input validation or source counts.

| Corpus | Entry point in `kotlinxmlsigner.verification` | Cases | Android scope |
| --- | --- | ---: | --- |
| Request | `TimestampRequestProbe` | 75 | Public protocol/lifecycle corpus; NEX here |
| Request internal failures | `TimestampNativeFailureProbe` | 6 | Host only |
| Request integration | `TimestampIntegrationProbe` | 27 | Public protocol/lifecycle corpus; NEX here |
| Response authentication | `TimestampResponseProbe` | 95 | Public protocol/lifecycle corpus; NEX here |
| Response internal failures | `ResponseNativeFailureProbe` | 8 | Host only |
| Response boundaries | `ResponseBoundaryProbe` | 53 | Public protocol/lifecycle corpus; NEX here |
| Response algorithms | `TimestampAlgorithmProbe` | 29 | Public protocol/lifecycle corpus; NEX here |
| Response schema | `TimestampSchemaProbe` | 119 | Public protocol/lifecycle corpus; NEX here |
| Existing DER certification paths | `certificate.OfflinePathExistingProbe` | 28 | Offline path corpus; NEX here |
| Signed certification paths | `certificate.RunSignedPathCorpus` | 32 | Offline path corpus; NEX here |
| Certification-path restrictions | `certificate.RunHardeningPathCorpus` | 17 | Offline path corpus; NEX here |
| Certification-path algorithms | `certificate.RunAlgorithmPathCorpus` | 30 | Offline path corpus; NEX here |
| Public path limits and lifecycle | `certificate.RunPublicPathBoundaryLifecycleCorpus` | 22 | Offline path corpus; NEX here |
| Certificate representation | `certificate.RunPathRepresentationCorpus` | 8 | Offline path corpus; NEX here |
| Generic offline certificate paths | `certificate.RunGenericOfflinePathCorpus` | 13 | Offline path corpus; NEX here |
| Packaged evidence internals | `qualification.evidence.RunInternalEvidenceCorpus` | 109 | Host friend-access checks |
| Unsigned OCSP requests | `certificate.RunOcspRequestContracts` | 34 | Public request corpus; NEX here |
| Offline OCSP responses | `certificate.RunOfflineOcspResponseContracts` | 38 | Public direct and delegated response corpus; NEX here |
| Offline direct CRLs | `certificate.RunOfflineCrlContracts` | 38 | Public assessment and lifecycle corpus; NEX here |
| Embedded timestamp CRL chronology | `certificate.RunEmbeddedCrlChronologyContracts` | 5 | Public assessment of pinned timestamp input and CRLs; NEX here |
| Embedded timestamp path revocation | `certificate.RunEmbeddedRevocationContracts` | 20 | Public observations and explicit requirements; NEX here |

| Timestamp signature key profiles | timestampkeys.RunTimestampSignatureKeyProfiles | 5 | Pinned offline RFC 3161 corpus; NEX here |

| OCSP issuer and response profiles | certificate.RunOcspIssuerProfileContracts | 11 | Pinned offline synthetic OCSP and explicit path corpus; NEX here |

The 123 internal cases include 14 failure-injection controls and 109 friend-access
checks against the packaged artifact. The other 699 cases use public suspend entry points.
This curation does not establish
that they executed in ART or qualify an Android artifact. Main-safety, cancellation,
concurrency, provider identities and failure boundaries remain assertions in the
referenced sources, not conclusions inferred from these JSON files.

## Sources and wire fixtures

`source-manifest.json` binds 100 project-authored Kotlin caller files, including the
PKIX probes and their host adapters. The evidence runtime and
shared coverage reporters have separate inventories. This directory contains
reusable caller contracts and fixture metadata.

The file-backed path corpora use synthetic public certificates and timestamp
responses from their respective directories under `fixtures/`. Each TSV lists
the exact size and digest of every member.
The other wire fixtures use exact literals or bounded constructions in the selected
Kotlin sources. `embedded-fixture-manifest.json`
records the decoded size and SHA-256 of 316 named Base64 literals: synthetic timestamp
responses, CMS/TSTInfo structures and public certificates. It references the source
path and symbol instead of duplicating the same DER files. Request literals and
parameterized hostile/budget constructions remain in the selected vector/check files;
the source manifest also binds those inputs. This inventory does not claim that each
literal is a distinct behavior case.

The fixture data is project-authored synthetic test material under Apache-2.0; see
`LICENSE` and `provenance.json`. Public certificate subjects and signed generation-time
fields are fixed synthetic test values. No private key is distributed or required.
Recreating the original signatures is not required: the immutable public bytes are
the test input. Normative RFC links identify protocol requirements and do not imply
that this suite implements every requirement or profile in those documents.

The unchanged probes emit a `matrixSha256` report-identity literal for seven corpora;
the request internal-failure and certification-path probes emit none. `registry.json` preserves those values
as `reportedMatrixSha256`. They are **not** checksums of the newly curated public
contract files. Each public contract instead has its own current file checksum in
`registry.json`, and `input-manifest.json` binds all distributable input files. This
separation preserves the serialized caller contract while omitting preparation history,
private paths and old reports from the public specifications.

## Argument and output contract

Each normal corpus invocation emits one JSON report and must exit with native code
zero. Each file-backed path or OCSP adapter takes its public fixture directory and the TSV
SHA-256. The limits and lifecycle, representation, and internal runners also take
the base signed corpus directory and its TSV SHA-256. Other normal invocations
take no arguments. Every report requires `completed=true` and the
exact ordered result rows. Timestamp and OCSP reports also require `allPassed=true` and the
registered matrix identity. Both certification-path reports require `allExecutedPassed=true`,
`matrixComplete=false`, and the ordered rows for their executed cases. Corpora
with parent assessments also report the full ordered list of parent states, including `NEX`.
Apply the same source bytes, runtime artifact, data, outputs,
warning/resolution rules and integrity controls to both coverage engines. Missing,
failed, unsupported and unexecuted work remain separate states.

Only these additional argument forms are accepted by their respective entry points:

| Entry point | Arguments | Output |
| --- | --- | --- |
| `TimestampRequestProbe` | `--vectors` | 20 TSV rows, 8 columns |
| `TimestampResponseProbe` | `--vectors` | 95 TSV rows, 12 columns |
| `TimestampAlgorithmProbe` | `--vectors` | 29 TSV rows, 12 columns |
| `certificate.OfflinePathExistingProbe` | `--case-manifest` | 28 TSV rows, 5 columns |
| `certificate.RunSignedPathCorpus` | `--case-manifest` | 32 TSV rows, 7 columns |
| `certificate.RunHardeningPathCorpus` | `--case-manifest` | 17 TSV rows, 6 columns |
| `certificate.RunAlgorithmPathCorpus` | `--case-manifest` | 30 TSV rows, 8 columns |

Request columns are ID, wire Base64, canonical Base64, digest algorithm, digest hex,
policy UTF-8 Base64 or `-`, nonce hex or `-`, and certificate-request Boolean. Response
and algorithm columns are ID, response Base64, digest algorithm, digest hex, policy
UTF-8 Base64 or `-`, nonce hex or `-`, certificate-request Boolean, comma-separated
accepted-policy Base64 values or `-`, supplied certificate Base64 or `-`, case kind,
expected rejection or `-`, and operation name or `-`. Rows have no header. Vector export
is a separate transport operation and contributes zero additional behavior cases.
The certification-path case manifests export IDs, inputs, caller times, expected
path results and unexecuted states. Other argument forms fail. Other entry points accept no export option.

From the checkout root, validate the complete public input selection without starting
a JVM:

```powershell
& ./evidence-verification/test-inputs/Validate-Inputs.ps1
```

This checks the exact input inventory, 100 source hashes, twenty-three corpus definitions,
822 ordered IDs and expected rows, report identity literals and fixture hashes.
The root build must bind these inputs to its actual compiled callers and evidence
artifact before executing and admitting new results. Compilation, static analysis,
formatting, behavior, coverage, Android execution and release qualification remain
separate gates. This input-only check grants none of those execution credits.

The certification-path cases cover a subset of offline assessment with explicit
anchors and caller times. Revocation, trusted time, hardware behavior and whole-library
release qualification remain separate work.

The OCSP schema fixtures derive from the pinned synthetic intermediate through
the .NET DER reader and writer. The version 1 layout omits the version field
and extensions, preserves the CertID data, and carries copied signature bytes
as layout data. Rejection variants change one serial, outer field or issuer
key field at a time. The trailing-input variant appends one zero octet.
The cases exercise unsigned request encoding and DER schema checks.
