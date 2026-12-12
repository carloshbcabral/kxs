# Verification audit tools

These are development tools for the Android library. They do not add runtime dependencies, providers, a Java consumer API or a network service. Use PowerShell 7.6 and the explicitly selected JDK 27+35. Native commands are opt-in through `-ExecuteJvm`; input preparation and report/ownership admission are IO-only. Keep outputs under ignored `build/` directories. Do not commit generated declarations, absolute-path input bindings, native logs, receipts, class files or key material.

`package-files.json` binds this source/policy package and its existing warning/process helpers. There are no downloaded tools or embedded binaries here. The original finite auditor uses the stable JDK Class-File API and reads application class bytes without loading or invoking the inspected classes. One Java source compiles to four auditor classes. The policy contains 85 exact method leaves, nine type leaves, two bootstrap leaves, seven exact checkpoint sites and five descriptor-specific seeds. Unknown capabilities, missing inputs, wrong hashes, unsafe bootstrap shapes, preview bytecode and incomplete closure fail.

## R70 source and artifact binding

Use `-ProductScope Core424` for the 424-source inventory with 1,407 product classes and eight protected parser classes. Both preparation commands check the checkout under `core/src`, the sources archive and the classes JAR embedded in the AAR against the producer export. The scope describes an inventory. It grants no workload approval. The resolver proof, scanner controls and measured runtime receipts are separate requirements.

Set `JAVA_TOOL_OPTIONS` to `-Djdk.net.unixdomain.tmpdir=<short-directory>` for the process using an existing directory without spaces. Run the examples from the checkout root. Continue to the next command only after the preceding command succeeds.

First build/export the actual packaged Android artifacts and compile the internal caller pool using the checked-in PENDING declaration. The exporter must produce `kxs-android-consumer-artifacts-v1`; it identifies source bytes, the actual AAR/classes JAR and runtime implementation files. Never combine source-recompiled product classes with packaged product classes on the measured runtime classpath.

Pass the core source directory containing both `main/kotlin` and `xmlFoundation/kotlin` to the auditor. Each file keeps its path relative to its own Kotlin root. Both roots must contain sources and logical paths must be unique across them.

For a matching scope, adjust the callback classes directory to the caller build layout.

```powershell
$prepared = & ./tooling/verification-audit/Prepare-R70.ps1 `
    -ProductScope Core424 -ArtifactManifest ./build/reports/verification/android-consumer-artifacts.json `
    -ProductJar ./build/verification-artifacts/core/classes.jar `
    -ProductClassesDirectory ./verification/build/coverage-inputs/core/classes `
    -ProductSourceDirectory ./core/src `
    -CallbackClass ./verification/build/classes/kotlin/main/kotlinxmlsigner/verification/XmlReferenceProbeSessions.class `
    -CallbackSource ./verification/src/main/kotlin/kotlinxmlsigner/verification/XmlReferenceProbeSession.kt `
    -OutputDirectory ./build/verification-audit/r70/attempt-001 | ConvertFrom-Json

& ./tooling/verification-audit/Run-R70.ps1 -Inputs $prepared.inputs `
    -ExpectedFreezeSha256 $prepared.freezeSha256 -JdkHome $env:JAVA_HOME -ExecuteJvm

$audit = './build/verification-audit/r70/attempt-001/execution/attempt-001/result.json'
& ./tooling/verification-audit/Run-Controls.ps1 -AuditResult $audit `
    -JdkHome $env:JAVA_HOME -OutputDirectory ./build/verification-audit/r70/controls-001 -ExecuteJvm

& ./tooling/verification-audit/Issue-R70Proof.ps1 -AuditResult $audit `
    -ControlsResult ./build/verification-audit/r70/controls-001/result.json `
    -OutputDirectory ./build/verification-audit/r70/proof-001

$proof = './build/verification-audit/r70/proof-001/proof.json'
& ./tooling/verification-audit/New-R70Declaration.ps1 -Proof $proof `
    -ExpectedProofSha256 (Get-FileHash -LiteralPath $proof -Algorithm SHA256).Hash.ToLowerInvariant() `
    -OutputDirectory ./build/generated/verification-audit/r70

& ./tooling/verification-audit/Validate-R70Proof.ps1 `
    -DeclarationReceipt ./build/generated/verification-audit/r70/declaration-receipt.json `
    -ArtifactManifest ./build/reports/verification/android-consumer-artifacts.json
```

Preparation verifies the product class directory against the exported classes JAR and source identity. The two dependency inputs are selected by exact stdlib/coroutines coordinates and producer hashes; filenames are not proof. Fingerprint labels are canonical and independent of workspace paths. The frozen synthetic R70 fixture is `verification/test-inputs/matrices/reference-engine70.json`; it contains no keys. A bounded source/paired-class snapshot is generated because the auditor consumes directory inventories; retain it as useful local evidence rather than copying caches or tool trees.

R70 runs fresh product and product-plus-checkpoint inventories/closures, requiring the same reachable method set, five seeds and seven checkpoints. It also checks the actual compiled coroutine callback, bootstrap, unchanged forwarding and singleton construction. It never imports a prior workstation's counters or proof. The 15 adversarial scanner cases, four exact array-overload controls and two scalar controls must execute locally before proof issuance. Only the fixture emitter runs; inspected adversarial fixture application methods do not run.

The generated declaration has the same package/FQN and five nullable evidence fields as the source template. Exclude the PENDING template when compiling the generated declaration. Compile and admit its three replacement classes without recompiling or shadowing the product, then execute the unchanged native70 workload and its binding/report controls. A static proof or generated HASH_BOUND declaration alone is not native70 PASS. No class pool should contain both declarations. Fingerprints deliberately exclude the generated declaration to avoid circular binding.

Validate-R70Proof.ps1 is IO-only and shares the live guard used by declaration generation and report admission. Run it before compiling the generated declaration, even when the compiler task would otherwise be up-to-date. It checks the current package, all transitive proof files, current publisher/source/class/dependency identities, all four independently recomputed fingerprints and the exact generated source/template bytes. A proof.json hash alone is insufficient after live inputs change.

This is a post-snapshot resolver/selection capability claim with one exact controlled checkpoint. It does not claim whole-creator, ASN.1, JCA, provider, dispatcher/Job, operating-system zero-I/O, dynamic security, Android ART execution, coverage or release qualification.

## Runtime origin, ownership and report admission

`Prepare-Origin.ps1 -ProductScope Core424 -ArtifactManifest <matching-export> -OutputDirectory <fresh-build-dir>` writes an IO-only resource input list. The default Full37 scope expects 167 product sources, 346 product classes and eight parser classes. `Build-Origin.ps1 -Inputs <inputs.json> -JdkHome <jdk> -ExecuteJvm` compiles the two existing origin tools, packages the premain guard, uses Java's own file-to-URL conversion and executes positive/wrong-hash controls. The workload must then run with the generated agent/manifest and a fresh receipt. Missing, duplicate, shadowed or changed raw resources fail before measured product execution. Construction controls do not substitute for the actual workload receipt.

`Invoke-OwnershipAudit.ps1 -Bindings <local-context.json> -Identity <vendor.identity>` validates the current maintained-parser source hash, exact ownership map and ordered added lines. Native reports and counters are not rewritten.

`Invoke-ReportAudit.ps1 -Registry <shared-registry.json> -Bindings <local-context.json> -Group <id> -Report <actual.json> -Stderr <actual.log> -NativeExit <code>` uses the shared exact-ID/typed-status validators. The local context supplies current expected ECDSA observations, wire validators and the fresh `r70Proof` record; no prior machine report is accepted as that proof. The registry and source corpus define expectations before execution. Optional `-Receipt` records the admitted local inputs without overwriting an earlier receipt.

RAW150 is supplemental comparative/coverage evidence. Admission requires its original ordered semantic fingerprint, exact 14 failing IDs, native exit1 and explicit failing status; it does not convert those failures into XML conformance. Protected product cases retain their own all-PASS contract. Host EI167/other NEX rows, exact cancellation/provider behavior and independent-reference/trust scope stay explicit. Report admission is not Android execution, coverage threshold success or release approval.

Source/fixture work in this package is original project development code under the repository Apache-2.0 license. The finite policy references standard library/JDK behavior without vendoring their implementations. Existing third-party tool/source licenses remain in their owning packages. No new library, framework, crypto provider or paid service is required. Actual cold construction, native controls, R70, analysis and integration remain mandatory local work; copying this recipe or another machine's receipts cannot supply those results.

The exact scalar leaf `java/lang/Long.hashCode(J)I` is limited to primitive shift/XOR/narrowing in the pinned JDK. The control matrix retains the original15 and primitive-overload4 cases and adds two isolated owned-hashCode callback controls: this exact Long leaf passes, while the same-owner unreviewed Long.bitCount(J)I fails. All21 controls require fresh actual scanner execution; no inspected fixture method is invoked.
