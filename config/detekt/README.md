# Kotlin analysis configuration

The analyzer is Detekt 2.0.0-alpha.6, used only during development. It is not a
runtime dependency. Configuration derives from that release's default settings
under the upstream [Apache-2.0 license](https://github.com/detekt/detekt/blob/v2.0.0-alpha.6/LICENSE).
The explicit rule activations are project configuration. Formatting belongs to
ktfmt; no baseline or source-directory exclusion hides runtime findings.

`analyzeRuntime` checks every runtime Kotlin source with full type analysis and
library API rules. `analyzeVerification` checks the separate host contract harness
without library-only API rules. Both require nonempty source/report input and
reject rule findings and analyzer runtime warnings. Compiler, formatter, Android
lint, behavior, coverage and packaged-consumer checks remain separate controls.

Current upstream toolchain warnings can block these tasks. A failed overall gate
does not become green merely because an individual compiler or behavior task
completed. See the generated local reports for actual outcomes.

Runtime analysis passes `-Xexplicit-api=strict` to Detekt's compiler, matching
the Android compiler. `RedundantVisibilityModifier` remains enabled and honors
that mode. `LibraryEntitiesShouldNotBePublic` excludes only the declared
API source files listed explicitly in `production.yml`: canonicalization,
signature input contracts, verification results, immutable protected-content
views and the suspend verification entry point. Internal packages remain
subject to that rule. Remove an exact-file exception when its public API is
removed. Optional evidence APIs use the same exact-file discipline; internal
codec sources remain checked.
`UseDataClass` has exact-file exceptions where immutable public configuration
contracts intentionally avoid generated `copy`/`componentN` binary API. This
resolves the conflict with the enabled `ForbiddenPublicDataClass` rule for
those declarations; it does not disable other analysis of their files.
The public `TimestampRequest.requestCertificate` property has a local
`BooleanPropertyNaming` suppression: its request-option name mirrors RFC3161's
`certReq` semantics. Other properties and rules remain checked. Revisit that
single declaration if the request API changes.
The response increment declares seven additional exact public API source files.
Its internal schemas, native guards and signature/certificate helpers retain
the library visibility rules. `TimestampResponseLimits.kt` and
`TimestampGenerationTime.kt` use regular immutable public classes to keep
generated `copy`/`componentN` methods outside the API, with the same exact-file
`UseDataClass` exceptions. `ForbiddenPublicDataClass` remains enabled. Remove
these exceptions if those API declarations are removed or their contracts change.
`LongParameterList` has the same exact-file exception for that one constructor's
seven named, independent security budgets. Grouping budgets solely to meet an
arbitrary parameter threshold would obscure their contract and add public API.
`ForbiddenPublicDataClass` remains enabled. Review these exact file exceptions
when adding or changing public API, especially another constructor in
`XmlLimits.kt`; they do not suppress other rules on those files.

Immutable signature result/view classes use the same exact-file resolution of
`UseDataClass` versus `ForbiddenPublicDataClass`: their generated `copy` and
`componentN` methods would expand the intended closed public contracts. All
other rules remain active for these files. The two private reason-conversion
methods in `SignaturePublicMapping` have local `CyclomaticComplexMethod`
exceptions: each is a single exhaustive, explicit enum translation without
fallback or processing logic. Reassess those exceptions if either method gains
algorithmic behavior or stops being an exhaustive typed translation.
