# Publication metadata gate

`Validate-Publication.ps1` validates the normal maintained-xmlutil publication against
`publication-contract.json`. This is an IO gate, separate from compilation, behavior,
Android execution and the native build's warning policy. It never changes publication
files or enrolls dependencies.

```powershell
$published = Join-Path $PWD 'build/verification-repository/io/github/carloshbcabral/kotlinxmlsigner/xmlutil-core-jvm/1.0.2.1-kxs.1'
& ./tooling/artifacts/Validate-Publication.ps1 `
  -ModulePath "$published/xmlutil-core-jvm-1.0.2.1-kxs.1.module" `
  -PomPath "$published/xmlutil-core-jvm-1.0.2.1-kxs.1.pom" `
  -OutputPath "$PWD/tooling/artifacts/build/publication-001.json"
& ./tooling/artifacts/Test-Publication.ps1 `
  -ModulePath "$published/xmlutil-core-jvm-1.0.2.1-kxs.1.module" `
  -PomPath "$published/xmlutil-core-jvm-1.0.2.1-kxs.1.pom" `
  -DestinationDirectory "$PWD/tooling/artifacts/build/controls-001"
```

`ModulePath` and `PomPath` are required. `ArtifactDirectory` defaults to the module's
parent and can point to the original artifacts when testing mutated metadata.
`OutputPath` is optional and must be new. `DiagnosticPaths` accepts an optional array of
completed stdout/stderr files. Every recognized warning is blocking, including the
unsuppressed Maven capability diagnostic. No warning whitelist is installed. A call
without logs explicitly reports `diagnosticsAssessed=false`; the surrounding strict
native build and a completed-log check remain necessary.

The export task must run the metadata gate after the normal publication tasks and
before admitting exported artifacts. Treat the validator, contract, actual module/POM
and referenced JAR/source JAR as inputs; a prior report cannot qualify changed bytes.
Run the completed-log check separately when the build's output is available:

```powershell
& ./tooling/artifacts/Validate-Publication.ps1 `
  -ModulePath "$published/xmlutil-core-jvm-1.0.2.1-kxs.1.module" `
  -PomPath "$published/xmlutil-core-jvm-1.0.2.1-kxs.1.pom" `
  -DiagnosticPaths @($CompletedBuildStdout, $CompletedBuildStderr)
```

## Exact POM capability limitation

The corrected publication has three capabilities on both `apiElements` and
`runtimeElements`: its distinct maintained identity, upstream `core`, and upstream
`core-jvm`. Gradle module metadata preserves all three. The Maven POM model cannot
represent the two additional upstream capabilities. Its `published-with-gradle-metadata`
comment must remain present so consumers with module-metadata support can prefer that
richer model. The gate does not claim that Maven-only consumers receive capability
conflict detection.

The sole local publication exception is
`suppressPomMetadataWarningsFor("apiElements")` and
`suppressPomMetadataWarningsFor("runtimeElements")` on publication `corrected`, coupled
to this mandatory metadata gate. There is no all-variants suppression and no log filter.
The gate closes the complete variant shapes, attributes, dependencies and file records,
so a new unsupported dependency/attribute/capability cannot silently use that exception.
Any unrelated warning still fails the native warning gate and `DiagnosticPaths`.
Remove or revise this local exception if the selected publication format can represent
the capabilities, or if this contract changes; repeat the controls after such a change.

## Contract and controls

The gate requires exactly the API, runtime and source variants. API depends on Kotlin
stdlib 2.4.21; runtime adds serialization core 1.12.0. The POM must publish stdlib with
compile scope and serialization **core-jvm** with runtime scope. It must retain the
Apache-2.0 license, distinct derivative identity and exact upstream coordinate/commit.
Both published archives must retain the checked-in license and provenance bytes.
Every declared artifact size and SHA-512/SHA-256/SHA-1/MD5 field must match its actual
published file. These legacy hash fields are checked as emitted metadata; SHA-256
records bind the resulting report.

The controls define their complete matrix before running. The positive uses the real
published files. The 42 synthetic negative mutations cover missing/extra/duplicate or
changed capabilities and dependencies, unsupported fields, variant/attribute drift,
file/path/digest mismatch, POM dependency scopes and identities, licenses, marker,
upstream identity, and unrelated/unsuppressed warnings. Each must fail with its exact
diagnostic. Mutation outputs remain under ignored `tooling/artifacts/build`; existing
attempts are never overwritten. No synthetic clean log is represented as an executed
Gradle build, and no IO control receives Android or release credit.
