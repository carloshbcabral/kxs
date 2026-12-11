# Maintained Detekt development tool

This package constructs the pinned development/CI analyzer from source. It adds no Android runtime dependency. It includes 35 implementation overrides, 16 build/configuration differences, 32 lock/verification files, nine immutable bootstrap inputs and 11 license/notice files. Source, patch and dependency identities are recorded in manifest.json, source-manifest.json, runtime-lock.json and package-files.json. No prebuilt analyzer, cache or machine-local qualification receipt is distributed here.

The derivation is 2.0.0-alpha.6-local-aa25-mr.2, based on the pinned experimental upstream source and Analysis API revisions in the manifests. This is not a supported upstream-release claim. The Analysis API receives only Multi-Release: true in a separately identified local derivative; every other ZIP payload is preserved. Original publisher inputs, derived identity, POM, patch and licenses are pinned. Do not resolve moving snapshots or substitute transitive JARs.

## Prerequisites and local state

Use PowerShell 7.6, JDK 27+35 and the project wrapper. Set JAVA_HOME explicitly and JAVA_TOOL_OPTIONS to exactly -Djdk.net.unixdomain.tmpdir=<short-existing-directory>. Do not add warning-suppression options. Downloaded inputs, source builds, installations and new receipts belong under ignored project-relative .tools/ paths. The directory private-maven-dev10 is a generated local Maven repository, not a remote service.

A fresh checkout must generate its own construction, installation, resource, comparison and configuration evidence before quality tasks may use the analyzer. Existing attempts/installations are deliberately not overwritten. Preserve them before an intentional update; an isolated checkout is appropriate for independent cold/offline reproduction.

## Explicit cold bootstrap

Bootstrap.ps1 runs one named phase. Network access is disabled by default. Request -AllowNetwork explicitly for each uncached preparation, construction or export phase that needs it. Publisher downloads are checksum-verified before use. Gradle construction uses strict dependency verification, existing locks, one worker, no daemon, no build cache and no lock updates; the wrapper distribution is checksum-pinned.

Run from the checkout root after selecting the JDK and existing socket directory:

```powershell
pwsh -NoLogo -NoProfile -File tooling/detekt-source/Bootstrap.ps1 -Phase Prepare -AllowNetwork
pwsh -NoLogo -NoProfile -File tooling/detekt-source/Bootstrap.ps1 -Phase Build -Attempt attempt-001 -AllowNetwork
pwsh -NoLogo -NoProfile -File tooling/detekt-source/Bootstrap.ps1 -Phase ExportInputs -AllowNetwork
pwsh -NoLogo -NoProfile -File tooling/detekt-source/Bootstrap.ps1 -Phase Audit -Attempt attempt-001
pwsh -NoLogo -NoProfile -File tooling/detekt-source/Bootstrap.ps1 -Phase RuntimeControls -Attempt attempt-001
pwsh -NoLogo -NoProfile -File tooling/detekt-source/Bootstrap.ps1 -Phase Qualify -Attempt attempt-001
pwsh -NoLogo -NoProfile -File tooling/detekt-source/Bootstrap.ps1 -Phase Accept -Attempt attempt-001
pwsh -NoLogo -NoProfile -File tooling/detekt-source/Bootstrap.ps1 -Phase Verify
```

Preparation accesses only immutable publisher URLs in the source/packaging manifests. Construction/export may also access repositories declared by the pinned Gradle builds. No paid service is required. Source construction and dependency retrieval consume disk, memory and time; a recipe does not establish an executed cold-cache result.

For offline reproduction, omit -AllowNetwork, provide only checksum-valid cached inputs/dependencies, and regenerate local construction/admission in an isolated checkout without copied acceptance receipts. Prepare.ps1 -Download remains an alias for explicit -AllowNetwork; neither flag is implicit. A new attempt alone does not overwrite an existing installed runtime or its qualification.

## Admission and quality boundaries

Build.ps1 records actual commands, source/package hashes, native exits, warnings and newly constructed artifacts. Install.ps1 selects exactly 68 unique runtime names in canonical order and the libraries plugin: 24 constructed artifacts and 45 external raw pins. Generated upstream launchers are not executed. Audit-Runtime.ps1 checks compiler/multi-release origin and ten standard plus one libraries providers. Test-RuntimeContract.ps1 checks canonical order and corrupt/missing/duplicate artifact rejection.

exportDetektAnalysisInputs exports current sources and real resolved classpaths. Requalify.ps1 uses one fresh source snapshot for the maintained and stock alpha.6 profiles: identical 30 cases, inputs, expected findings/native exits and warning/report/resolution controls. Stock failures remain visible. Accept-Qualification.ps1 admits the local matched/resource results; Verify.ps1 rejects missing, stale or changed source/package/installation/evidence bindings. Compiler, analysis, formatting, behavior, coverage and Android gates remain separate.

Generate-Configs.ps1 moves exactly the mapped rule blocks while retaining values and handles only the supported processors stanza. Ambiguous or nondefault inputs are rejected. No rule option, severity or warning policy is weakened. The UnnecessaryAny symbol-identity override preserves direct-element recommendations while rejecting member projections; its patch and fixed regression fixtures are included.

Any override, build profile, lock, dependency, configuration adapter or runtime change invalidates the package identity and requires fresh construction and paired local qualification. Upstream overrides and adversarial fixtures retain their raw provenance bytes and scopes. Licenses and notices are in licenses/. Construction or analyzer acceptance is not Android behavior, complete upstream-suite qualification or release approval.
