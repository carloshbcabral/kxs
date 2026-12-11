package kotlinxmlsigner.privatefixtures.multireference

import java.security.KeyPair
import java.security.Security
import java.security.interfaces.RSAPublicKey
import kotlinxmlsigner.XmlSameDocumentSignatureOptions

/** One shared predeclared matrix; Android supplies its real opaque-key callback separately. */
internal object MultiCases {
    suspend fun run(fixture: MultiFixture, opaqueKey: (suspend () -> KeyPair)? = null): Unit {
        val providers = Security.getProviders().toList()
        MultiPositiveCases(fixture).run()
        val integrity = MultiIntegrityCases(fixture)
        val admission = MultiAdmissionCases(fixture)
        integrity.first()
        admission.first()
        integrity.last()
        admission.last()
        val guards = MultiGuardRunner(fixture)
        MultiTopologyGuardCases(guards).run()
        MultiIdentityGuardCases(guards).run()
        MultiUriGuardCases(guards).run()
        MultiConstructorCases(fixture).run()
        MultiExactBudgetCases(fixture).run()
        MultiCreationBudgetCases(fixture).run()
        MultiVerificationBudgetCases(fixture).run()
        val keys = MultiKeyLifecycleCases(fixture)
        keys.first()
        val cancellation = MultiCancellationCases(fixture)
        cancellation.privateWorkerIdentity()
        cancellation.beforeCreation()
        cancellation.beforeVerification()
        cancellation.afterMetadata()
        val reuse = MultiReuseCases(fixture)
        reuse.concurrent()
        reuse.recovery()
        val ownership = MultiOwnershipCases(fixture)
        ownership.ownedDescriptors()
        MultiMainCases(fixture).run()
        ownership.foreignPrefix()
        keys.harmlessError()
        cancellation.nestedIdentity()
        check(
            fixture.counts() ==
                MultiCounts(
                    creation = MultiTotals.HOST_CREATIONS,
                    verification = MultiTotals.HOST_VERIFICATIONS,
                    constructors = MultiTotals.CONSTRUCTORS,
                ),
        )
        check(fixture.originals.keys.toList() == MultiCapturePlan.ids)
        check(fixture.originals.values.sumOf { it.targets.size } == MultiTotals.PORTABLE_REFERENCES)
        opaque(fixture, opaqueKey)
        val after = Security.getProviders().toList()
        check(providers.size == after.size && providers.indices.all { providers[it] === after[it] })
    }

    private suspend fun opaque(fixture: MultiFixture, selected: (suspend () -> KeyPair)?): Unit {
        if (selected == null) {
            fixture.notExecutedOpaque()
            return
        }
        fixture.row("K01") {
            val pair = selected()
            // This is an explicit fixture-origin check, not a product private-export counter.
            val isEncodingUnavailable = pair.private.encoded == null
            val publicKey = pair.public
            check(
                isEncodingUnavailable &&
                    publicKey is RSAPublicKey &&
                    publicKey.modulus.bitLength() == MultiTotals.RSA_BITS,
            )
            val options =
                XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("B")))
            val created =
                multiCreated(fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, pair))
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("A", 0)),
                count = 2,
                index = 0,
                id = "A",
                text = "alpha",
            )
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("B", 1)),
                count = 2,
                index = 1,
                id = "B",
                text = "beta",
            )
            fixture.save(
                id = "K01",
                created = created,
                pair = pair,
                targets = listOf("A", "B"),
                isOpaque = true,
            )
            check(
                fixture.counts() ==
                    MultiCounts(
                        creation = MultiTotals.ANDROID_CREATIONS,
                        verification = MultiTotals.ANDROID_VERIFICATIONS,
                        constructors = MultiTotals.CONSTRUCTORS,
                    ),
            )
            listOf(
                "ANDROID_OPAQUE_KEY_CALLBACK=true",
                "FIXTURE_ENCODING_UNAVAILABLE=$isEncodingUnavailable",
                "PAYLOADS=MATCH,MATCH",
                "KEY_ORIGIN_REQUIRES_ANDROID_ADAPTER_EVIDENCE",
            )
        }
    }
}
