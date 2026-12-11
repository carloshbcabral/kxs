# Independent two-signature append admission

This development tool uses the current 17-source / 57-resource qualified independent
oracle. Its native classpath contains only those classes, Kotlin stdlib and Apache
Santuario. Product code and private keys are not native oracle inputs.

Prepare a dataset from an actual standalone HOST producer assessment, its unchanged
17 captures and the explicitly selected public shared matrix. The adapter validates
the real producer process, all 43 observation rows (42 PASS plus Android-only K01),
34 creation and 51 verification calls, compiled producer resources, captures and
original signature preservation. It compares every non-golden field of the original
and public shared matrices; independent old-source XML/SPKI and the explicitly
pinned old-goldens manifest bind the golden data separately. A projection transfers
no native approval to a new producer, runtime or release.

Call Prepare.ps1 with ProjectRoot, RuntimeManifest/ExpectedRuntimeManifestSha256,
HostAssessment/ExpectedHostAssessmentSha256, CaptureRoot,
PublicFixtureDeclaration/ExpectedPublicFixtureDeclarationSha256,
GoldenRoot, GoldenManifest/ExpectedGoldenManifestSha256,
SharedMatrix/ExpectedSharedMatrixSha256, OutputBase and a new OutputDirectory.
All file records are generated locally; generated datasets, captures and receipts
belong in ignored build directories. Never include their machine paths or results
in this source package.

Invoke.ps1 takes Dataset/ExpectedDatasetSha256, SocketDirectory, OutputBase and a new
OutputDirectory. Without Execute it performs IO preflight only. With Execute it
starts one bounded owned JVM, writes the original controller result and preserves
all diagnostics. Read.ps1 takes the dataset, Execution/ExpectedExecutionSha256 and
new output arguments; it separately admits the exact captured observations. An
original generic warning failure remains false: 447 expected negative warnings
are classified by exact case, URI and digest while original cases require zero.

The portable oracle population is 204 rows, 804 native cryptographic Boolean
observations, 204 old-signature preservation facts, 1,089 resolver deliveries and
17 target-location rejection controls. Parser/resolver controls are separate.
Exceptions do not stand in for false Boolean results. LF and CRLF may coexist in
JVM context/logger transport; lone CR, blank lines, missing records, unknown
contexts, changed digests and extra or missing warnings fail. Original bytes are
hashed unchanged.

This first producer adapter accepts the actual standalone HOST assessment contract.
Matched Full collection and Android parent adapters require their actual current
parent receipts and are not implemented here. This tool makes no ART, key-origin,
coverage, trust, union-payload or release claim. The opaque oracle entrypoint exists
in the qualified module, but this producer adapter does not admit an opaque dataset.
