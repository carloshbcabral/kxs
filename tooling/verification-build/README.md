# Packaged-artifact development adapters

These PowerShell 7.6 tools coordinate development checks for the Android library.
They do not define a desktop JVM product, change cryptographic providers, publish
artifacts or establish release qualification. Keep generated input manifests,
logs, receipts, traces and synthetic keys under ignored build directories.

Use the repository Gradle wrapper, the pinned JDK 27 and Android SDK platform 37.
Select JAVA_HOME and ANDROID_HOME explicitly. JAVA_TOOL_OPTIONS must contain only
`-Djdk.net.unixdomain.tmpdir=<existing-absolute-short-directory>`. The native
formatter is pinned by [tooling/formatter](../formatter/README.md). Construct and
admit the maintained analyzer using [tooling/detekt-source](../detekt-source/README.md)
before invoking primary analysis.

Run the normal workflow from PowerShell or CI before invoking Gradle `:check`.
Execute `aggregate-normal` through `Invoke-WorkflowStep.ps1 -Mode Execute` and
retain the executor's `result.json`. Pass its path and SHA-256 to `:check`:

```powershell
$receipt = '<aggregate-normal executor directory>/result.json'
$sha = (Get-FileHash -LiteralPath $receipt).Hash.ToLowerInvariant()
./gradlew.bat :check --offline --no-daemon --max-workers=1 --warning-mode=fail `
  --dependency-verification=strict `
  "-PnormalCoverageWorkflowReceipt=$receipt" "-PnormalCoverageWorkflowReceiptSha256=$sha" `
  -PnormalCoverageCheckAttempt=attempt-001
```

Use a fresh check attempt. Use `-PktfmtExecutable=<absolute-path>` with the pinned
formatter if you keep it outside the checkout. `:check` runs formatting, static
analysis and lint and verifies the full paired coverage and native controls from
that same checkout. It rechecks the source snapshot and the collected reports
without rerunning the workloads. Changes to the snapshot require a fresh workflow.
The remaining completion stages and Android and release gates are separate.

| Adapter | Responsibility |
| --- | --- |
| Build-Callers.ps1 | Build and export seven caller pools against the actual Android AAR; require the current generated R70 declaration. |
| Analyze-Callers.ps1 | Run current maintained primary analysis for those seven pools with each pool's exact analysis classpath. |
| Generate-Fixtures.ps1 | Compare creation inputs in two actual owned processes and generate seven synthetic key pairs in a third owned process. |
| Run-R70.ps1 | Execute the current source-bound reference audit workload. |
| Report-Coverage.ps1 | Admit an existing matched collection and actual JaCoCo reports, then run native IntelliJ reporting and both engines' integrity controls. |
| Interop-Qualify.ps1 | Compile, analyze and format the isolated independent oracle; export its actual runtime and quality bindings. |
| Interop-HostIndex.ps1 | Bind existing host-generated public XML/key captures without signing again or copying key material. |
| Interop-EnvelopingCollection.ps1 | Revalidate current Normal Full provenance and run two independent enveloping capture oracles with a qualified formal runtime. |
| Interop-DetachedCollection.ps1 | Revalidate current Normal Full provenance and run two independent detached raw-octet capture oracles with a qualified formal runtime and explicit public fixture declaration. |

The caller runtime has three closed profiles: `legacy` contains the first four
pools; `enveloping` and `detached` each contain only their own isolated pool.
Public, enveloping and detached compile and analyze without friendship. The legacy
classpath is preserved; both isolated analysis classpaths contain only the actual
product and seven runtime JARs. The shared key loader has identical source bytes in
three compiler selections; those outputs never coexist in one process.

`Build-Callers.ps1 -R70DeclarationDirectory <absolute-directory>` explicitly selects
a generated declaration through the recorded Gradle property
`r70DeclarationDirectory`. The selected directory must stay inside the project
build root with ordinary directory ancestors and no reparse points. Omit the
option to retain `build/generated/verification-audit/r70`. Use a new directory
for a fresh audited declaration while preserving the old declaration and receipt.

The current Full contract has 36 groups per engine, 72 fresh native traces,
144 core/patch receipts and 2119 scoped IDs per engine: 2101 PASS, 14 required
supplemental RAW FAIL and host EI167/EE092/DD192/K01 NEX. Core ownership is 154 Kotlin
sources and 317 class payloads plus eight maintained parser classes, giving 325
protected origins. The 64 input controls (14 + 24 + 26) and 244 protocol controls
(38 ECDSA + 24 RAW + 52 enveloping + 80 detached + 50 multireference) remain separate from product
behavior and numeric coverage admission. The disjoint core/parser/evidence
aggregate owns 317 + 8 + 92 = 417 classes.

Collector preparation and execution are documented in
[tooling/verification-runner](../verification-runner/README.md). Android APK,
device execution and owned closure controls are documented in
[development/android-verification](../../development/android-verification/README.md).
Independent XML verification consumes public captures using
[development/interop-verification](../../development/interop-verification/README.md).

The fresh completion plan schedules `run-enveloping-oracles` after oracle
qualification. It binds the current eleven-source/44-resource compiler export and
formal runtime to both engines' actual Full fixture, process identities, reports,
and public capture bytes. The gate requires 120 oracle rows, 360 Boolean checks,
280 classified expected negative warnings and 24 transport controls. Its output
stays under the checkout's root build directory; prior archives, signing
recreation and collector replay are excluded. Existing EI120 datasets remain
separate gates. Successful earlier datasets do not replace the current fixture's
independent verification.

The separate `run-detached-oracles` stage binds the same qualified runtime to both
engines' actual PORTABLE40 captures and the public fixture declaration fixed
before creation. It requires 240 oracle rows, 720 Boolean checks, 560 classified
expected negative warnings and 24 reader controls. Raw resource bytes remain
octets; no private-key material, signing recreation, collector replay or Android
key-origin approval is imported.

The separate `run-multireference-oracles` stage binds the same qualified runtime
to both engines' actual PORTABLE29 captures. Each dataset contains 29 original
documents, 71 direct References, 115 scenario rows, 513 Boolean checks and 371
classified expected negative warnings; the public bridge also requires 12
transport negatives per dataset. It revalidates the Normal Full36 parent,
process/capture provenance and the public fixture declaration fixed before
creation. Signing recreation, collector replay, Android key-origin and trust
approval are excluded. Current development checks passed the matched eight host
datasets across EI, enveloping, detached and multiple-reference workloads; those
are separate workloads, not a comparative score. Android capture verification
and shared host/four-Android-context controls remain separately bound gates.
Inputs must bind current source, artifact, classpath, analyzer and native process
records. Missing or changed records fail. A process exit, report, threshold,
Android test and independent oracle result are distinct gates. IO-only controls
provide no product coverage credit. Native coverage counters remain unmodified;
the primary engine must meet 95% lines and 90% branches per owned module and in
aggregate, with JaCoCo differences retained on the same workloads.

The IO readback adapter accepts an explicit PID-reuse reconciliation contract.
It retains the original failed controller observation and each actual launch PID
and UTC instant; it neither invents a successful parent exit nor reruns product
operations. This reconciliation path is separate from successful new executions.
Fresh attempts must retain their own receipts.

Preserve useful outputs and caches. A repeatable artifact is not automatically
disposable. Never use historical workstation reports as proof of a fresh checkout,
Android execution or a qualified release.


Full 36 uses seven compiler/primary receipts,72 fresh workload processes and
144 core/parser receipts, covering 317 actual product plus 8 parser class payloads.
Matched JaCoCo reporting requires the same 36 workload inputs for each module.
The aggregate union is 317+8+92=417 disjoint classes; ownership identities and
95%lines/90%branches remain mandatory per module and in aggregate. A reporter
miss, warning, missing report or unevaluated gate never becomes a passing counter.

`Prepare-Workflow.ps 1` binds current PC64 output into both Normal preflight and
the actual Full invocation. It uses a new per-attempt R70 declaration directory
and passes it explicitly to Build-Callers, preserving useful old declarations.
`Prepare-VerificationCompletion.ps 1` adds the current Full multi-reference oracle
step after separate formal compiler/primary/format qualification. Its independent
runtime is 11 sources/44 resources/two dependencies, with no product or friend path.
Each of the two MR datasets requires 29 originals/71 references/115 scenario rows,
513 Boolean checks,371 exact expected negative warnings and 12 transport negatives.
Generic expected-warning `passed=false` is retained and independently classified;
host K01 is NEX, and real Android opaque-key qualification is separate.

For a new source-only checkout, the evidence module requires its fresh eight
groups/412 cases per engine. In an inspected development checkout,
`-ExistingEvidenceCollection`, `-ExpectedExistingEvidenceCollectionSha 256` and
`-ExistingEvidenceControllerDirectory` may explicitly reuse original parent 0 facts
only when all 92 owned classes,41 sources,63 caller sources/resources,six runtime JARs,
test/identity records and effective 92-origin source bytes are unchanged. The
325-to 92 adapter must invert exactly and reproduce the original derived sources;
the changed main audit-package hash alone does not mean evidence behavior changed.
The old collection is reopened unchanged; fresh reporting/integrity/aggregate
gates still run. There is no automatic archive fallback, relocated-record
rebinding, old core approval transfer or automatic 412 replay. If original G paths
changed while preserved C evidence remains, retain its historical meaning and
resolve that specific provenance gap before reuse. An intentional fresh run in
development requires a documented `-FreshEvidenceReason`; source-only CI remains
fresh by construction.
