# Maintained xmlutil core correction

This implementation dependency is a distinctly identified derivative of
`io.github.pdvrieze.xmlutil:core-jvm:1.0.2.1`. It is not an official xmlutil release.
Its development coordinate is:

```text
io.github.carloshbcabral.kotlinxmlsigner:xmlutil-core-jvm:1.0.2.1-kxs.1
```

The correction consumes supplementary Unicode scalars in XML names, preserves
the original BMP declaration/processing-instruction lookahead, and rejects a
leading colon in an NCName. It does not add product support for XML 1.1, DTDs,
external entities, streaming input or relaxed parsing. The strict kxs
input, namespace, entity and resource guards remain necessary.

## Source and build identity

[provenance.properties](provenance.properties) records the original tag/commit,
binary/source archive checksums, exact source entry, reviewed patch checksum,
corrected-source checksum and upstream code-generation contracts.
[patches/KtXmlReader.patch](patches/KtXmlReader.patch) contains the reviewable source
change. The original copyright header remains in the generated corrected source;
the modification is marked there. [LICENSE](LICENSE) matches upstream's Apache-2.0
COPYING text.

From the repository root, use the checked-in Gradle wrapper:

```powershell
.\gradlew.bat :xmlutil-core-jvm:assemble :xmlutil-core-jvm:verifyClosureAbi
```

The recipe verifies the pinned original artifacts and patch, applies exact hunk
contexts, compiles the corrected source with the upstream module/default-interface
contracts, and replaces exactly eight original class entries in a new JAR. It
preserves all other original entry payloads byte for byte, including the original Java
factory, Kotlin module metadata, module descriptor and R8 rules. It never edits
the downloaded cache JAR or ships a duplicate-class overlay.

The binary and complete sources archives include the license, patch and
provenance. ZIP ordering and timestamps are deterministic. Generated identities,
patch ownership line maps and closure/ABI verification reports are under this
module's `build/reports`; archives are under `build/libs`.

The dependency follows upstream bytecode/API contracts. KotlinXmlSigner remains
an Android library built with the modern Kotlin toolchain selected in the root
version catalog; this dependency does not define a standalone Java product target.

## Native development archives

In the multiplatform build, the [Native producer](native/build.gradle.kts)
checks the hash of the 1.0.2.1 Native source archive and its original reader.
The five target-specific source JARs are byte-identical. The build uses the
Linux x64 source JAR once and the same checked patch result as the JVM build.
The [Native source pins](native/provenance.properties) also cover a Kotlin
2.5 compiler adjustment in `AbstractElement` that drops an unreachable empty
string fallback from a final non-null getter. Native sources retain Kotlin
language and API 2.4. The JVM build uses language 2.4 and API 2.3.

Run `:xmlutil-core-native:verifyNativeReaders` with `-PkxsKmp` and the
Kotlin/Native 2.5.0 `klib` tool. The task creates local KLIBs for iOS ARM64
and its ARM64 simulator, macOS ARM64, Linux x64 and Windows x64. It checks
each module identity before comparing every other line of `klib dump-abi`
against that target's upstream artifact. The corrected identity is
`io.github.carloshbcabral.kotlinxmlsigner:xmlutil-core-native`.
These local archives are development inputs. Distribution requires the
upstream license, source and modification notices alongside the artifacts.

## Dependency coexistence

The corrected artifact retains upstream package/class names. **Do not package it
together with the official core JAR.** Its Gradle Module Metadata declares the
official `core` and `core-jvm` capabilities as well as its own capability. Gradle
therefore rejects two competing core providers instead of choosing one silently.

If another dependency requests official xmlutil core, inspect the exact resolved
versions and qualify an explicit replacement/exclusion in the consuming project.
The correction is based on version 1.0.2.1; it does not establish compatibility
with arbitrary later upstream versions. No global substitution is installed by
this library.

Maven POM metadata cannot represent these capabilities. Use normal Gradle Module
Metadata consumption. POM-only repositories or consumers require an explicit
replacement/exclusion and their own duplicate-class verification. The associated
publication warnings remain visible; they are not suppressed.

## Verification boundaries

Public-operation tests exercise the corrected parser through KotlinXmlSigner.
The primary `:verification:intellijVendorCoverageVerify` task measures literal
added executable lines/branches from the hash-verified patch, without changing
the owned-library coverage denominator. It requires 95% lines and 90% branches,
bound class/source/data identities and nonempty native reports. JaCoCo remains
available through `:verification:vendorPatchCoverageVerify`; its different native
attribution is retained in `coverageEngineComparison`, using the same corpora and
51 executable source-line IDs. Whole rebuilt-class counters remain separate.

The current development snapshot is not a qualified release. Tool-warning gates
remain blocking. Preserving unchanged upstream source does not mean its entire
legacy implementation passes the project's source rules or complete XML corpus.
The raw observer retains 14 known conformance failures among 150 cases; guarded
product behavior is a distinct contract. This dependency's guarded use does not
qualify it for direct standalone security-sensitive XML processing.
