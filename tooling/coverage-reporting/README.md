# Coverage reporting controls

Development-only sources and PowerShell 7.6 adapters for the selected IntelliJ
1.0.777 and JaCoCo 0.8.16 engines. Original project code uses Apache-2.0; see the
root LICENSE. This package contains no native binaries, traces, execution receipts
or observed product counters. It consumes newly produced build inputs.

## Ownership and IO entry points

Generate a new ownership binding from the two explicit current files:

```powershell
& tooling/coverage-reporting/Export-OwnershipInputs.ps1 `
  -CurrentSource <coverage-source-tree/KtXmlReader.kt> `
  -PatchApplication <current-patch-application.json> -OutputPath <fresh-ownership-inputs.json>
```

The CurrentSource path must be the exact source selected by vendor.identity,
including its location in the measured source tree. No glob or cache search is
performed. The policy pins the maintained source and patch map, all 72 added
source lines, 51 executable rows and the unchanged 95% line/90% branch criteria.
These are source ownership contracts, not historical measured coverage. A change
to the maintained patch requires an explicit reviewed policy update.

```powershell
& tooling/coverage-reporting/Test-PatchOwnership.ps1 `
  -IdentityDirectory <current-core-and-vendor-identities> `
  -OwnershipInputs <ownership-inputs.json> -OutputDirectory <fresh-controls-directory>

& tooling/coverage-reporting/Test-ReporterProtocol.ps1 `
  -IdentityDirectory <current-core-and-vendor-identities> `
  -OwnershipInputs <ownership-inputs.json> -OutputDirectory <another-fresh-directory>

& tooling/coverage-reporting/Test-Diagnostics.ps1 `
  -IdentityDirectory <current-core-and-vendor-identities> `
  -OwnershipInputs <ownership-inputs.json> -SocketDirectory <selected-absolute-short-directory> `
  -OutputDirectory <another-fresh-directory>
```

The first command preserves eight ownership controls per engine label. The second
preserves the 17 fixed reporter protocol cases in reporter-protocol-matrix-v1.json.
The third applies the same eight diagnostic cases to both labels: empty output,
the selected socket option, wrong socket, additional option, warning, class/data
mismatch, publication metadata warning and ambient JDK option. These are IO-only
protocol tests. Their synthetic counters never provide product coverage credit.
All output directories must be fresh; outputs stay outside this source package.

## Classify actual native reports

ReporterGuard.ps1 requires Engine (INTELLIJ or JACOCO), Kind (core or vendor),
IdentityDirectory, OwnershipInputs, XmlPath and LogPath. IntelliJ also supplies
its actual SummaryPath and NativeExit. JaCoCo supplies NativeTaskSucceeded only
after the actual reporter task succeeds; it leaves NativeExit at its sentinel.
SocketDirectory is explicit when the selected JAVA_TOOL_OPTIONS line is present.
Other ambient options are rejected. The existing enabled warning policy in
tooling/detekt-source/warnings-regex.txt remains blocking, including native
class/data mismatches and publication metadata warnings.

```powershell
& tooling/coverage-reporting/ReporterGuard.ps1 `
  -Engine INTELLIJ -Kind core -IdentityDirectory <identities> -OwnershipInputs <ownership.json> `
  -XmlPath <native.xml> -SummaryPath <native.properties> -LogPath <actual-diagnostic.log> `
  -NativeExit <actual-exit> -SocketDirectory <selected-directory>
```

IntelliJ native exit 1 is accepted as an integrated measurement only when the
actual XML/properties show a numeric miss and the exact expected failure message
and two native stack frames match. Exit 0 requires passing gates and clean
diagnostics. Unexpected exceptions, missing/duplicate counters, altered identities,
changed summaries and warnings reject integration.

A successful JaCoCo report task may still measure a failed threshold. Its
classification preserves `measurementValid=true`, `thresholdPass=false` and
`moduleQualified=false`; no threshold-related native exit is invented. Never
promote integration acceptance to module qualification. The classifiers write
separate derived summary/classification JSON beside the native XML and never
rewrite that XML or its executable rows.

Core counters come directly from unique LINE/BRANCH root counters. Vendor counters
come only from the 51 unique executable rows selected by the unchanged 72-line
source ownership policy in the exact parser package/source file. Whole dependency
totals remain available in the original XML and are not substituted for owned
patch counters. Filesystem paths are compared canonically on the current platform;
Java resource URI spellings are not changed by this package.

Identity/source/class/data validation and native process provenance must precede
classification. A boolean CLI flag cannot replace the actual successful JaCoCo
task record. The build must bind the XML, diagnostic log, sources, class trees,
data and process results to its current input manifest. Reporters, native controls,
threshold evaluation and final release admission are separate gates. Include the
evidence module and all owned modules in the repository's aggregate gate.

## Native API integrity controls

src/kxscoverageqa/NativeChecks.java is one unchanged project-owned source producing
NativeChecks.class and NativeChecks$Operation.class. It calls the existing
CoverageIdentity/CheckedCoverageEngine Kotlin development helpers,
ProjectDataLoader.load for IntelliJ and ExecFileLoader.load for JaCoCo. It does
not reimplement instrumentation or binary coverage codecs.

Compile once using the selected JDK with `javac -Xlint:all -Werror --release 27`.
The explicit classpath contains the current internal caller pool (with the Kotlin
coverage helpers), real implementation dependencies, the three selected IntelliJ
reporting tools and the JaCoCo core dependencies already resolved by the build.
Do not add SDK/API stubs, another product class pool or a new framework. Pin source,
compiler command, tool JARs and the two actual class outputs by hash. Retain the
compiler exit/diagnostics as a distinct gate.

The native invocation has exactly seven arguments:

```text
kxscoverageqa.NativeChecks ENGINE core.identity vendor.identity CORE_RECEIPT VENDOR_RECEIPT NATIVE_CORE_XML FRESH_WORK_DIRECTORY
```

Invoke once for each engine against that engine's actual fresh receipt/data and
native XML. The same 16 negative controls are defined in
native-integrity-matrix.json; valid nonempty module data/XML are prerequisites.
Parse the actual completion JSON and require matching engine, completed/allPassed,
matrix coverage-native-integrity-both-v1 and count 16. Its identity constructors
check current source/class trees and the corrected vendor JAR payloads. Its loaders
exercise the actual engine APIs. Missing/empty/corrupt data, stale hashes, duplicate
receipts, warnings and altered source/class/vendor bytes must reject.

Keep the expected corrupt-data diagnostic captured by this test separate from
unexpected diagnostics. Run in an owned fresh process with a deadline and retain
all actual output. Its expected negative mutations are test-only outputs, never
replacement reports or classpath artifacts. Source preparation does not execute
the native controls and does not qualify product behavior, ART or a release.
