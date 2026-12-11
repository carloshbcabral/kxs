# Android append runtime verification

This profile consumes the APKs produced by this module from the current packaged AAR. It does not compile production Kotlin sources into the consumer and does not use friend paths. Keep all output, fixture keys, installed SDK/JDK files and pre-existing AVDs outside the source package.

The shared workload contains 42 portable rows. Android adds K01 using an actual opaque AndroidKeyStore RSA key and verifies both old and new signatures. Every API30/API37 debug/R8 cell must report 43 passed rows, 35 creation calls, 53 verification calls, 18 captured documents, 36 signatures and 70 references. Main entry/resumption, worker execution, cancellation, unchanged provider identity/order, alias cleanup and public-key binding are mandatory. These checks do not assess certificate trust, hardware security, physical ARM devices or biometrics.

## SDK inspection

Complete the Build, Lint and Primary steps and run `tools/Read-Packaging.ps1` first. Each receipt must belong to the same preparation and AAR. The packaging reader extracts the actual DEX inventory; no previous APK class or DEX counts are accepted as expected values.

```powershell
$sdkPlan = Join-Path $work 'build/sdk-inspection'
& "$profile/sdk-tools/Prepare-SdkInspection.ps1" `
    -PackagingReadback "$work/packaging/result.json" `
    -ExpectedPackagingSha256 (Get-FileHash "$work/packaging/result.json").Hash.ToLowerInvariant() `
    -AndroidSdkHome $androidSdkHome -JdkHome $jdkHome `
    -DestinationDirectory $sdkPlan
& "$profile/sdk-tools/Invoke-SdkInspection.ps1" `
    -PreparationDirectory $sdkPlan `
    -ExpectedPreparationSha256 (Get-FileHash "$sdkPlan/preexecution-freeze.json").Hash.ToLowerInvariant() `
    -SocketDirectory $socketDirectory -Attempt inspection-001 -Execute
```

The SDK runner executes APK signature verification with warnings as errors, rejects one-byte signed-content damage independently for each APK, reads actual manifests, inventories every DEX and checks the R8 mapping. Native command vectors, executable bytes, process identities, Common parent receipts and both log streams are revalidated. The planned operation count is six plus the current total DEX count. SDK inspection alone is not Android execution.

Analyzer exception metadata is derived from the actual 25 source mappings. This profile has no local `SuspendFunInFinally` exception. Its two primary analyses must have zero findings, resolution diagnostics and warnings; no historical exception flag is accepted as a waiver.

## Explicit AVD selection and execution

Supply an external JSON document with schema `append-avd-selections-v1` and exactly two `avds` entries, ordered by API30 then API37. Each entry declares `api`, `name`, absolute `home` and an explicit distinct even `port` between 5554 and 5682. These must be pre-existing x86_64 AVDs with their image directories under the selected SDK. This controller does not create or download images. AVD names and homes are supplied by the operator rather than embedded in source.

```powershell
$config = Join-Path $work 'build/art-configuration.json'
& "$profile/art-orchestration/New-AppendArtConfiguration.ps1" `
    -PreparedReceipt "$work/prepared.json" `
    -ExpectedPreparedSha256 (Get-FileHash "$work/prepared.json").Hash.ToLowerInvariant() `
    -PackagingReceipt "$work/packaging/result.json" `
    -ExpectedPackagingSha256 (Get-FileHash "$work/packaging/result.json").Hash.ToLowerInvariant() `
    -SdkAssessment "$sdkPlan/attempts/inspection-001/assessment.json" `
    -ExpectedSdkSha256 (Get-FileHash "$sdkPlan/attempts/inspection-001/assessment.json").Hash.ToLowerInvariant() `
    -PrimaryReceipt "$work/primary/result.json" `
    -ExpectedPrimarySha256 (Get-FileHash "$work/primary/result.json").Hash.ToLowerInvariant() `
    -AvdSelections $avdSelections -GradleUserHome $gradleUserHome `
    -SocketDirectory $socketDirectory -DestinationFile $config
& "$profile/art-orchestration/Invoke-AppendArt.ps1" `
    -Configuration $config `
    -ExpectedConfigurationSha256 (Get-FileHash $config).Hash.ToLowerInvariant() `
    -RunId run-001
```

The last command previews the frozen plan. Add `-Execute` only in the exclusive Android window after all JVM/Gradle/SDK jobs and unrelated emulators have ended. The controller uses an explicit `adb start-server` prerequisite before the inventory. Only empty stderr or the exact two default TCP5037 startup information lines are accepted there. Unknown, partial, wrong-port, error or warning output fails. Inventory, installation, instrumentation and closure continue to require their strict original stderr outcomes.

Each AVD runs hidden, read-only and at 1536MiB, through an owned Windows ShellExecute launcher with unredirected parent streams. Debug then R8 run sequentially; the owned AVD closes in `finally` before the next API. PID/start-time/executable/command/serial/AVD identities are checked. The controller never requests global ADB shutdown or terminates unrelated processes. A failed attempt remains preserved and requires a fresh run ID.

Before choosing an emulator owner for cleanup, the controller establishes terminality of the exact shell child using its process handle, PID and start time. A still-running child is stopped and awaited without terminating descendants; the original timeout/failure remains preserved separately from this quiescence receipt. Published emulator owners use the existing identity-checked shutdown. Missing ownership with any remaining emulator, or unproven child terminality, blocks completion and subsequent work rather than claiming successful cleanup.

Cell readers use exact JSON date strings and a single typed `Byte[]` for canonical comparison. They bind the successful Common parent, all ten ADB child operations, APK/source/assets, report wire data and both public capture archives. Fourteen transport controls execute per cell. `Read-AppendFourCells.ps1` additionally requires four distinct current cells and two verified owned closure parents.

## Common envelopes and independent verification

`common-controls/Invoke.ps1` adapts this profile to the shared SC001-SC024 matrix: 24 categories and 35 probes in each of HOST and four Android contexts. Supply `PreparedInputs`, `Cell`, and a fresh `DestinationDirectory` under the build root. For HOST, pass the exact `HostJavaToolOptions` used by its normal public Common parent. For Android, also supply its actual `CellResult` and `NativeControllerReceipt`. The HOST adapter revalidates public `kxs-multisignature-behavior-inputs-v1`, its current sources/runtime/compiled outputs, command argument file, Common logs and original observations; it does not infer HOST approval from Android results.

Run all five contexts after the current cells succeed. These IO controls must not count as new product crypto operations or new Android executions. Independently verify each portable and opaque capture set through the project's strict interoperability tools. A four-cell result deliberately leaves Common envelopes and independent XML verification pending until those separate controls run. No result from this profile qualifies the entire library or a public release.

After the successful stage, `common-controls/Invoke-Five.ps1` accepts `PreparedInputs`, `ArtStageResult`, `ExpectedArtStageSha256`, `HostJavaToolOptions` and a fresh `DestinationDirectory`. It revalidates the current four-cell result and both closures, then runs the same 24/35 matrix in all five contexts and records the actual 120 category results and 175 probes. It starts no native processes.
