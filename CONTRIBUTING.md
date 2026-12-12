# Contributing to kxs

The project is in early development. Review the README and the documented
support of the release you use before proposing changes. Planned support is not
delivered support. Keep authored
code, comments, diagnostics, tests, documentation, and pull requests in English.

## Contributions and licensing

Original project work is licensed under [Apache-2.0](LICENSE). Unless explicitly
stated otherwise, contributions intentionally submitted for inclusion are subject
to that license under its contribution terms. Only submit material you have the
right to license, including any required employer or other owner authorization.
Preserve applicable existing authorship and attribution notices. This guidance
does not transfer copyright ownership or introduce a separate contributor license
agreement, assignment, or mandatory sign-off policy.

Identify the origin, version, license, modifications, and required notices of any
third-party code, schema, test vector, fixture, or generated material. Public
availability alone does not establish redistribution permission. Dependency
licenses remain separate from the product license. Do not add a copyright holder,
organization, affiliation, or publication namespace by assumption.

## Changes and verification

Keep changes focused and explain the behavior, security implications, evidence,
and remaining limits. New material dependencies or public architecture changes
need maintainer review before adoption.

Run the relevant compiler/API, formatting, static-analysis, behavior, coverage,
interoperability, documentation, and packaging controls as they become available.
Record commands, exit codes, versions, and platform details. An unavailable
control or unexecuted test is a pending result, not a pass. Runtime coverage gates
are at least 95% lines and 90% branches per module and aggregate; security-critical
acceptance and rejection cases remain mandatory regardless of percentages.

Comparisons must use the same predefined inputs, operations, expected outputs,
positive and negative controls, execution conditions, and approval criteria for
every candidate. Do not weaken controls, hide warnings, or treat compilation or
cross-compilation as runtime qualification. JVM results do not qualify Android ART.

Use synthetic keys and data. Never submit credentials, real private keys,
customer data, or private workspace information. Imported synthetic fixtures still
need provenance and licensing records.

## Development controls

Use the checked-in Gradle wrapper with an installed JDK 27 and Android SDK
platform 37. Dependency versions, locks and verification metadata belong together;
do not replace a failing toolchain with an unrecorded local version.

The development build currently pins AGP 9.5.0-rc02 to qualify its upstream
Gradle configuration fix. Detekt 2.0.0-alpha.6 is also a development-only tool.
Their prerelease status does not waive compiler, analysis, warning or release
controls. The selected analyzer is the source-built maintained derivation
described in [tooling/detekt-source](tooling/detekt-source/README.md), with fresh
local construction and admission required. The formatter is the pinned native
ktfmt 0.65 distribution described in [tooling/formatter](tooling/formatter/README.md).

When refreshing dependency locks and checksums, resolve the lazily created lint
configurations in the same successful command:

```powershell
.\gradlew.bat :verification:dependencies :xmlutil-core-jvm:lint :core:lintDebug :core:lintRelease --write-locks --write-verification-metadata sha256
```

A dependency report alone does not populate every lint test classpath.

From PowerShell, the existing Gradle aggregate entry point is:

```powershell
.\gradlew.bat qualityCheck --continue
```

Packaged-artifact verification uses a workload bound to the artifact and its case registry. Check which stages the Gradle task executed and inspect the separate Android consumer and independent XML oracle results. See
[tooling/verification-runner](tooling/verification-runner/README.md),
[development/android-verification](development/android-verification/README.md)
and [development/interop-verification](development/interop-verification/README.md)
for those separate gates. A successful subset is not release admission.

Compilation, Android lint, formatting, type-aware analysis, contract behavior and
runtime coverage are separate controls. `:core:assembleRelease` builds the Android
AAR. The `verification` module is a host development harness; it is not a JVM
consumer artifact or a substitute for ART tests of a packaged Android consumer.

The document contract collector records all required case outcomes, including
unsupported cases. Its behavior gate requires all cases to pass. Supplementary
reader/writer boundary probes contribute independent runtime coverage; their
counts do not replace the document corpus. Runtime coverage includes the entire
runtime source scope, with only harness classes excluded.

IntelliJ coverage is the primary Kotlin development measurement, with 95% lines
and 90% branches required separately for the complete owned runtime and maintained
parser patch. `coverageIntegrityCheck` rejects changed inputs, corrupt data,
warnings and missing/duplicate reports. `coverageEngineComparison` retains JaCoCo
on the same corpora and patch source-line IDs; native compiler-generated counters
differ and must not be manually adjusted to manufacture equivalence. The explicit
JaCoCo numeric tasks remain available for comparison.

The raw parser observer retains all 150 original cases, including 14 known FAIL
outcomes and native exit 1. Collecting that evidence for coverage does not approve
raw XML conformance; the guarded public-operation corpora must still all pass.

The maintained analyzer has its own strict construction and qualification gates;
historical stock-analyzer warning failures are not current-tool results. Complete
public development integration and release admission remain unfinished.
Inspect the generated reports for current outcomes. Do not
disable warning enforcement, lower coverage thresholds, reinterpret an unsupported
case as a pass, or publish a qualified release while these controls fail.

## Multiplatform development build

The default build still compiles the Android implementation. The opt-in
`-PkxsKmp` build compiles a subset of the same Core sources, stages selected
portable files under `build/kmp` and uses separate dependency locks. Its AAR
is incomplete. Keep it out of applications until the signing, trust, packaging
and device checks have been qualified.

Use JDK 27, the Android 37 SDK and the checked-in wrapper. Run the following
from the repository root. On Windows use `gradlew.bat`. Pass the absolute path to
the Kotlin/Native 2.5.0 `klib` executable with the environment variable
`ORG_GRADLE_PROJECT_kxsKlibTool` if it is outside PATH.

```sh
./gradlew -PkxsKmp --no-configuration-cache :core:jvmTest :core:testAndroidHostTest :core:verifyKmpRuntime :core:bundleAndroidMainAar
./gradlew -PkxsKmp --no-configuration-cache :xmlutil-core-native:verifyNativeReaders :core:compileCommonMainKotlinMetadata
```

Use `:core:mingwX64Test` on Windows. Select the corresponding Kotlin/Native
test task on other supported hosts. A host can compile KLIBs for more targets
than it can link and run. Report disabled targets and missing runtimes separately.
JVM and Android host tests do not exercise a device or its keystore.

The KMP compiler uses Kotlin 2.5.0 and Android Gradle Plugin 9.5.3. Keep
cryptography-kotlin provider types private. Awesn1 handles kxs ASN.1 policy.
The provider tests use generated keys with independent public key encodings.
The default build retains its Android coverage and vendor patch checks.

## Security-sensitive reports

Do not disclose an unpatched vulnerability, exploit, secret, or affected private
data in a public issue or pull request. A private reporting channel has not yet
been established; this document does not invent an address, response commitment,
or enabled GitHub security feature. Establish and verify a private reporting route
with the maintainer before transmitting sensitive details. A verified security
policy and reporting channel are required before a qualified public runtime release.
