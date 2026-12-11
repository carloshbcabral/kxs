package kotlinxmlsigner.privatefixtures.multisignature

import java.security.KeyPair
import java.security.Provider
import java.security.Security
import kotlinxmlsigner.XmlSignatureAlgorithm

/** The same 42 portable labels run on host and every Android debug/R8 cell. */
internal object AppendCases {
    suspend fun runShared(fixture: AppendFixture): Unit {
        val providers = Security.getProviders().toList()
        AppendPositiveCases(fixture).run()
        AppendSelectionCases(fixture).run()
        AppendTamperCases(fixture).run()
        AppendGuardCases(fixture).run()
        AppendTopologyCases(fixture).run()
        AppendQuotaCases(fixture).run()
        AppendCancellationCases(fixture).run()
        AppendLifecycleCases(fixture).run()
        check(
            fixture.counts() ==
                AppendCounts(
                    creation = AppendTotals.CREATIONS,
                    verification = AppendTotals.VERIFICATIONS,
                ),
        )
        appendSameProviders(providers)
    }

    /**
     * Android supplies a real owned AndroidKeyStore handle with separately bound origin evidence.
     */
    suspend fun opaque(fixture: AppendFixture, pair: KeyPair): Unit =
        fixture.row("K01") {
            val providers = Security.getProviders().toList()
            val request = fixture.request().copy(privateKey = pair.private, publicKey = pair.public)
            val created = appendCreated(fixture.append(request))
            val signer =
                AppendSigner(
                    role = "ANDROID_KEYSTORE",
                    key = pair.public,
                    algorithm = XmlSignatureAlgorithm.RSA_SHA256,
                    targets = listOf("A", "B"),
                    slot = AppendTotals.NEW_SLOT,
                )
            val document = fixture.document(created, appendInput(), signer)
            appendBothValid(fixture, document)
            fixture.save("K01", document, isOpaque = true)
            appendSameProviders(providers)
            check(
                fixture.counts() ==
                    AppendCounts(
                        creation = AppendTotals.ANDROID_CREATIONS,
                        verification = AppendTotals.ANDROID_VERIFICATIONS,
                    ),
            )
            listOf(
                "OLD_PORTABLE_VALID=true",
                "NEW_ANDROID_KEYSTORE_VALID=true",
                "ALL_FOUR_REFERENCES_VALID=true",
                "KEY_ORIGIN_REQUIRES_ACTUAL_PLATFORM_REPORT=true",
            )
        }
}

private fun appendSameProviders(before: List<Provider>): Unit {
    val after = Security.getProviders().toList()
    check(before.size == after.size)
    check(before.indices.all { before[it] === after[it] })
}
