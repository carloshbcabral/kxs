# Android verification consumer

The optional detached and multi-reference qualification profiles require
`KXS_ANDROID_QUALIFICATION_ROOT` to point to an absolute, caller-owned
directory. Their numbered qualification directories must be direct children.
Set `KXS_ANDROID_SHARED_ENVELOPE_ROOT` to an absolute shared-envelope packet
directory when that packet owns its evidence output. Otherwise the
shared-envelope checks use the configured build directory.

This standalone development project tests the published Android AAR through a normal
Android application. It does not compile product sources. Its bridge uses the exact
`classes.jar` extracted by the producer as a compile-only Kotlin friend, so internal
negative controls can exercise the same runtime AAR. Runtime dependencies remain the
normal published AAR and its transitive Android variants.

The explicit selection contains 24 caller sources: 15 shared sources from
`verification/src`, eight Android harness sources, and one Android JCA fixture adapter.
The host adapter uses paired host key files; the Android adapter instead generates
fresh platform keys. Exactly one adapter is compiled. `Prepare.ps1` copies the selected
bytes to an audited local stage used by a normal Android source set. Both compiler and
lint see that stage. Source origins, exact hashes, compiler inputs, normal dependency
resolution, actual lint source models and APK assets are checked separately.

## Prerequisites

Use PowerShell 7.6 or later, the repository's Gradle wrapper, JDK 27 in `JAVA_HOME`,
and an existing Android SDK in `ANDROID_HOME`. Install platform 37, build tools
37.0.0, command-line tools, platform-tools and the emulator explicitly before running.
These scripts do not download SDKs or images. The Windows emulator ownership tools
require explicit existing API 30 and API 37 x86_64 AVDs, AVD homes and free even console
ports. Run one emulator at a time. Gradle targets JVM bytecode 17; Android minSdk is 30.

Produce the normal core and maintained-parser publications with the root development
recipe. Pass its generated `build/reports/verification/android-consumer-artifacts.json`
manifest to preparation. The manifest schema is `kxs-android-consumer-artifacts-v1`:
`coordinate`, explicit local `repository`, `artifacts` (`aar`, `module`, `pom`,
`classesJar`, each with `path` and `sha256`), and explicit `repositoryArtifacts`
(`coordinate`, `path`, `sha256`) for the core and maintained-parser publications.
Paths resolve relative to the manifest. The extracted friend must match the AAR entry.
The consumer never trusts a Maven-local coordinate or enrolls arbitrary repository files.

## Prepare and build

Run from the repository root. Preparation is IO only and creates local current-input
pins, the 75 data assets, runtime binding, audited source stage and strict dependency
verification metadata. Its metadata starts with the reviewed root manifest, adds the
verified Google application marker, and admits only explicit producer pins. Existing
preparations are preserved; move a useful previous `build` directory to a separately
ignored local location before creating a successor, rather than deleting it automatically.

```powershell
$consumer = Join-Path $PWD 'development/android-verification'
& "$consumer/Prepare.ps1" -ArtifactManifest "$PWD/build/reports/verification/android-consumer-artifacts.json"
$pwsh = (Get-Process -Id $PID).Path
# Only when the normal dependency graph or publication version requires a lock update:
& "$consumer/tools/Invoke-OwnedProcess.ps1" -Executable $pwsh `
  -Arguments @('-NoProfile','-File',"$consumer/tools/Build-Child.ps1",'-WriteLocks') `
  -WorkingDirectory $PWD -DestinationDirectory "$consumer/build/execution/build-lock-update"
# Admission always uses a subsequent strict build without --write-locks.
& "$consumer/tools/Invoke-OwnedProcess.ps1" -Executable $pwsh `
  -Arguments @('-NoProfile','-File',"$consumer/tools/Build-Child.ps1") `
  -WorkingDirectory $PWD -DestinationDirectory "$consumer/build/execution/build-strict"
& "$consumer/tools/Read-Packaging.ps1" `
  -BuildTerminal "$consumer/build/execution/build-strict/terminal.json" `
  -DestinationDirectory "$consumer/build/packaging"
```

The checked-in locks preserve the qualified graph. A version/graph change requires a
reviewed update followed by the strict repetition. Compiler warnings, Gradle warnings,
app/bridge lint findings, duplicate classes, unexpected assets and changed pins fail.
The bridge exports exact SDK-bound debug/release typed inputs for the root maintained
static-analysis runner. That analysis and deterministic formatting are separate gates;
packaging alone does not qualify them. The app keeps only its framework Instrumentation
entry point; product classes remain eligible for normal R8 shrinking and renaming.

## Inspect the actual APKs

```powershell
& "$consumer/tools/Prepare-SdkInspection.ps1" `
  -PackagingReadback "$consumer/build/packaging/result.json" `
  -DestinationDirectory "$consumer/build/sdk"
$freeze = (Get-FileHash "$consumer/build/sdk/preexecution-freeze.json" -Algorithm SHA256).Hash.ToLowerInvariant()
& "$consumer/tools/Run-SdkInspection.ps1" -PreparationDirectory "$consumer/build/sdk" `
  -ExpectedPreparationSha256 $freeze -Execute
& "$consumer/tools/Assess-SdkOutputs.ps1" -PreparationDirectory "$consumer/build/sdk"
```

Both APKs receive the same SDK controls: signature verification with warnings fatal,
manifest inspection, each actual DEX inventory, duplicate/provider namespace checks,
and a one-byte mutation inside the exact stored primary DEX. The mutation preserves
APK length and is never repacked; the signature verifier must reject its signed-content
digest. There are six fixed SDK operations plus one per actual DEX (14 for the qualified
eight-DEX pair). Tool files and APK/DEX inputs are pinned locally before execution.

## Run four actual Android cells

Use an explicit new output directory for every attempt. Example values below are
parameters, not machine defaults. Supply real pre-existing AVD names and homes.

```powershell
& "$consumer/tools/Launch-Emulator.ps1" -Api 30 -Avd $Api30Avd -AvdHome $Api30AvdHome `
  -Port $Api30Port -DestinationDirectory "$consumer/build/execution/owner30"
foreach ($cell in @('api30-debug','api30-r8')) {
  & "$consumer/tools/Run-Cell.ps1" -Cell $cell `
    -PackagingReadback "$consumer/build/packaging/result.json" `
    -SdkAssessment "$consumer/build/sdk/attempts/inspection-001/assessment.json" `
    -OwnerFile "$consumer/build/execution/owner30/owner.json" `
    -DestinationDirectory "$consumer/build/execution/$cell"
}
& "$consumer/tools/Close-Emulator.ps1" -OwnerFile "$consumer/build/execution/owner30/owner.json" `
  -DestinationDirectory "$consumer/build/execution/closed30"
# Repeat with Api 37, its explicit AVD/home/port and cells api37-debug / api37-r8.
& "$consumer/tools/Read-FourCells.ps1" `
  -CellResults @('api30-debug','api30-r8','api37-debug','api37-r8').ForEach({"$consumer/build/execution/$_/result.json"}) `
  -ClosureResults @("$consumer/build/execution/closed30/result.json","$consumer/build/execution/closed37/result.json") `
  -DestinationDirectory "$consumer/build/four-cells"
```

Each cell checks owner PID/start time, parent/child identity, AVD, API and ABI before
and after execution. Native children have a 120-second limit and separate stdout,
stderr and terminal receipts. Installation uses the selected current APK; no clear-data,
uninstall, global ADB kill, snapshot wipe or unrelated-process stop is performed.
Closure validates ownership again and confirms owned processes and serial disappear.
If execution fails, preserve its original attempt and use a new output directory;
report IO may be repeated against the same captured stdout without rerunning behavior.

The common matrix is 167 engine rows, 165 codec rows and 24 real Android Keystore
controls per cell. EI167 is a composite completion receipt requiring all 24 Keystore
controls, not an additional cryptographic operation. The original shared report retains
its host-pending row. Public creation covers three curves, three signature hashes, six
canonicalization methods and two URI forms, plus twelve RSA default cases. Every cell
exports 120 XML/public-key pairs (240 files), bounded and hash checked; private key
encoding and format are never read. The 12 transport mutations are IO controls, not
extra Android behavior cases. The asset-name preflight also rejects 25 pathname negatives.

Run the separate root independent XML oracle over each cell's extracted `readback/generated`
dataset before claiming independent full-XML interoperability. That oracle runs on the
host over Android-generated bytes; it is not an ART execution or a trust assessment.

## Local analyzer exception and scope

`AndroidKeystoreCases.kt` has one expression-level
`@Suppress("SuspendFunInFinallySection")` on the inner cleanup dispatcher switch.
The outer `withContext(NonCancellable)` Job is inherited because the inner context
changes only the dispatcher. The maintained rule currently examines the nearest
`withContext` argument and does not recognize that inheritance. Cleanup remains
non-cancellable and off-main. Remove the local exception once the analyzer recognizes
the inherited Job; no global suppression or baseline is used.

All local builds, reports, public-key/XML captures, APKs, ownership receipts, mutable
verification metadata and caches stay ignored. Publish only reusable code, synthetic
licensed inputs and this developer recipe. These emulator checks do not establish ARM,
physical-device, hardware-backed-key, biometric/per-operation-authentication, native
operation interruption, ART coverage, trust/profile support or whole-library release
qualification. Preserve those boundaries when reporting a new run.
