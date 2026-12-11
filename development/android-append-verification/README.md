# Append Android source profile

This development-only profile consumes the actual published Android AAR through ordinary Gradle dependencies. It selects twenty unchanged public shared sources and five Android adapters. The compiler classpath uses the exact `classes.jar` embedded in that AAR as `compileOnly`; friendship is forbidden. The HOST caller is a development check and does not add a desktop product target.

All output directories must be explicit, fresh directories outside the source checkout. Inputs and failed attempts are preserved. The source payload consists of reproducible source and configuration; synthetic fixture inputs and execution output are supplied through explicit external paths. Reuse existing Gradle caches. A new preparation copies only sources, configuration, exact local publications and dependency metadata; it does not duplicate SDK installations, emulator images or caches.

## Inputs and preparation

Export the root artifact manifest and the public `:verification:exportMultiSignatureInputs` inputs using the repository's existing strict bootstrap. Both must describe the current actual AAR. Supply the existing synthetic seven-role fixture directory separately; the public declaration and file hashes are checked before Android packaging. No fixture keys are generated.

The commands below use caller-defined absolute variables, not stored environment paths. Execute native commands sequentially with no live emulator during JVM gates. `Run-Host.ps1` starts the current public HOST caller through the existing Common parent. `Prepare.ps1` independently validates the original Common result, launch, argument file, logs and all forty-two shared rows plus HOST K01 NEX.

```powershell
$profile = Join-Path $RepoRoot 'development/android-append-verification'
& "$profile/Run-Host.ps1" -HostInputsManifest $HostInputs -ExternalFixtureDirectory $FixtureDirectory -JdkHome $JdkHome -SocketDirectory $SocketDirectory -OutputDirectory $HostRun
& "$profile/Prepare.ps1" -ArtifactManifest $ArtifactManifest -JdkHome $JdkHome -AndroidSdkHome $AndroidSdkHome -ExternalFixtureDirectory $FixtureDirectory -HostInputsManifest $HostInputs -HostControllerReceipt "$HostRun/native/result.json" -ExpectedObservations "$HostRun/observations/observations.tsv" -HostJavaToolOptions "-Djdk.net.unixdomain.tmpdir=$SocketDirectory" -OutputDirectory $QualificationRoot
$prepared = Join-Path $QualificationRoot 'prepared.json'
$preparedSha = (Get-FileHash -LiteralPath $prepared -Algorithm SHA256).Hash.ToLowerInvariant()
& "$profile/Invoke.ps1" -Preparation $prepared -ExpectedPreparationSha256 $preparedSha -Stage Build -OutputDirectory "$QualificationRoot/build-001" -SocketDirectory $SocketDirectory
$build = "$QualificationRoot/build-001/result.json"
$buildSha = (Get-FileHash -LiteralPath $build -Algorithm SHA256).Hash.ToLowerInvariant()
& "$profile/Invoke.ps1" -Preparation $prepared -ExpectedPreparationSha256 $preparedSha -Stage Lint -CompileReceipt $build -ExpectedCompileSha256 $buildSha -OutputDirectory "$QualificationRoot/lint-001" -SocketDirectory $SocketDirectory
& "$profile/Invoke.ps1" -Preparation $prepared -ExpectedPreparationSha256 $preparedSha -Stage Primary -CompileReceipt $build -ExpectedCompileSha256 $buildSha -OutputDirectory "$QualificationRoot/primary-001" -SocketDirectory $SocketDirectory
$lint = "$QualificationRoot/lint-001/result.json"
$lintSha = (Get-FileHash -LiteralPath $lint -Algorithm SHA256).Hash.ToLowerInvariant()
$primary = "$QualificationRoot/primary-001/result.json"
$primarySha = (Get-FileHash -LiteralPath $primary -Algorithm SHA256).Hash.ToLowerInvariant()
& "$profile/tools/Read-Packaging.ps1" -LintReceipt $lint -ExpectedLintSha256 $lintSha -PrimaryReceipt $primary -ExpectedPrimarySha256 $primarySha -Preparation $prepared -ExpectedPreparationSha256 $preparedSha -BuildReceipt $build -ExpectedBuildSha256 $buildSha -OutputDirectory "$QualificationRoot/packaging-001"
```

`Build` executes ordinary debug and release/R8 packaging, exports the actual compiler and runtime classpaths, and checks that no core production source is compiled in the consumer. `Lint` runs all four app/bridge debug/release tasks and rejects every reported issue. `Primary` analyzes both actual compiler variants with the repository's maintained analyzer, unfiltered libraries, strict explicit API and enabled diagnostics. Disabled incremental compilation preserves the qualified Windows source staging behavior. No rule suppression or analyzer exception is introduced.

The profile copies the existing repository wrapper, selected version catalog, Android-specific verification metadata, app/bridge locks and resources with provenance. Only the exact current exported core coordinate is replaced in the derived app lock. Local dependency pins are merged from verified artifact records; all other pins remain unchanged. Application plugin marker pins are mandatory. No lock writing, blind checksum writing, trust-all or network fallback is enabled.

`append-android-consumer-inputs-v1` records source mappings, forty bound assets, the runtime binding, producer artifacts, exact class inventory, local publications, tool inputs and the normal HOST binding. Class counts derive from the actual AAR and are not constants. Compiler/runtime exports use `append-actual-aar-agp-compiler-inputs-v1` and `append-actual-aar-android-runtime-inputs-v1`. Preparation binds the complete producer/reader source closure, and every later gate revalidates it. Packaging requires the current four lint and two primary gates, exact APK variant metadata and real release/R8 output files. Packaging emits `append-android-packaging-v1`; each variant includes the APK and extracted DEX file records. DEX counts derive from the APK.

## Remaining execution gates

A successful build, lint, analysis or ZIP read does not prove Android execution. Continue with the public sibling SDK/ART readers and controller: native SDK signing/DEX checks, API 30 and API 37 debug/R8 execution, actual opaque AndroidKeyStore origin, Main/worker/cancellation behavior, all fourteen transport controls per cell, owned lifecycle closure, shared Common envelope controls and independent portable/opaque cryptographic oracles. Preserve their original successful native parents. Each gate requires its own original successful native parent. Physical hardware, StrongBox and biometric authorization require their own evidence.

This source integration candidate has no native approval by itself. Reformat/check new scripts and Gradle configuration, run the source policy, then execute a fresh bootstrap and all gates affected by public producer/reader integration. The five Kotlin adapter bytes remain unchanged from their qualified source afterimages; reuse their source-quality evidence only where input identity is proved.