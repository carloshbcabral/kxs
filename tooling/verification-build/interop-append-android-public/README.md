# Independent verification of current public Android append captures

This source-only adapter reuses the qualified 17-source independent append oracle and its strict reader package. It accepts only the normal public Android producer contract `append-android-cell-v1`. Its dataset, execution and admission schemas have the distinct `kxs-independent-public-append-android-` prefix. It does not accept prototype cell schemas or import prior admissions.

The public producer must complete its actual AAR consumer Build, four Lint tasks, both Primary analyses, SDK signing/DEX inspection, four API30/API37 debug/R8 cells, fourteen transport controls per cell, both owned closures and all five Common envelope contexts. The Common aggregate must contain exactly SC001-SC024 and 35 probes in each of HOST and four Android contexts. This adapter revalidates all those existing receipts by managed IO before preparing or reading an oracle dataset.

`Public-Prerequisites.ps1` validates actual Common `result.json`, `launch.json`, arguments/argfile and stdout/stderr for Build, Lint and both analyzer JVMs. It uses only fields actually produced by those controllers; it does not synthesize start-time metadata. Primary checks bind the unfiltered actual compiler libraries, 25 source paths, strict flags, installed analyzer runtime, argument file and zero findings/resolution diagnostics/warnings. The current SDK reader revalidates its native jobs and Common parent. The current public cell reader revalidates ten ADB children, exact device/APK/source identities, Main/worker/cancellation witnesses, opaque AndroidKeyStore origin, capture wire/archives and fourteen transport controls. The Common adapter reconstructs all five actual source envelopes and replays every saved probe with its exact expected diagnostic. Both real owned closures are revalidated.

All source/profile files are bound through the normal producer closure. The source reader must be the canonical `development/android-append-verification/art-tools/Read-AppendCell.ps1` under the supplied project root. Executable commands do not come from capture data. The independent oracle's own runtime/source/classes/quality closure and package remain separate and unchanged.

## Preparation

Run only after the current public producer and Common-five result actually exist. All variables below are explicit caller-supplied paths or hashes. Use fresh external output directories and preserve failed attempts. Existing installed tools, compiled oracle runtime and useful caches should be reused.

```powershell
$adapter = Join-Path $projectRoot 'tooling/verification-build/interop-append-android-public'
$cellReader = Join-Path $projectRoot 'development/android-append-verification/art-tools/Read-AppendCell.ps1'
& "$adapter/Prepare.ps1" `
    -CoreToolsRoot $coreToolsRoot -ProjectRoot $projectRoot `
    -RuntimeManifest $oracleRuntime -ExpectedRuntimeManifestSha256 $oracleRuntimeSha `
    -CellAssessment $cellReceipt -ExpectedCellAssessmentSha256 $cellReceiptSha `
    -CellReader $cellReader -ExpectedCellReaderSha256 $cellReaderSha `
    -PreparedInputs $preparedInputs -ExpectedPreparedInputsSha256 $preparedInputsSha `
    -CommonFiveControls $commonFiveResult -ExpectedCommonFiveSha256 $commonFiveSha `
    -PublicFixtureDeclaration $publicDeclaration -ExpectedPublicFixtureDeclarationSha256 $publicDeclarationSha `
    -GoldenRoot $goldenRoot -GoldenManifest $goldenManifest -ExpectedGoldenManifestSha256 $goldenManifestSha `
    -OutputBase $outputBase -OutputDirectory $preparationOutput
```

Preparation creates one portable17 and one opaque AndroidKeyStore1 dataset from the same actual cell. Repeat for all four cells. It starts no native process and grants no independent cryptographic approval. If the shared producer workload changes, update and qualify its profile/source selection and this adapter contract together before generating datasets.

## Execution and admission

```powershell
& "$adapter/Invoke.ps1" -CoreToolsRoot $coreToolsRoot `
    -Dataset $dataset -ExpectedDatasetSha256 $datasetSha `
    -SocketDirectory $socketDirectory -OutputBase $outputBase -OutputDirectory $executionOutput
# The command above previews only. Add -Execute in the root-owned exclusive JVM window.
& "$adapter/Read.ps1" -CoreToolsRoot $coreToolsRoot `
    -Dataset $dataset -ExpectedDatasetSha256 $datasetSha `
    -Execution "$executionOutput/execution.json" -ExpectedExecutionSha256 $executionSha `
    -OutputBase $outputBase -OutputDirectory $admissionOutput
```

Every dataset uses one original native oracle process over the exact ART capture bytes. Common may retain `passed=false` because the mutation workload intentionally emits warnings; its actual native exit must remain zero. The strict oracle reader must validate every expected negative diagnostic and reject any positive or unaccounted warning. Never rewrite that generic controller result or reuse an admission as a source producer receipt. `Read.ps1 -ReadOnly -ExpectedAdmissionSha256 ...` replays the complete current admission without creating a new output.

Independent verification does not assess certificate trust, whole-library release readiness, physical ARM hardware, StrongBox or biometric authorization. Host JVM execution is a development oracle over Android-produced bytes and does not add a desktop product target.
