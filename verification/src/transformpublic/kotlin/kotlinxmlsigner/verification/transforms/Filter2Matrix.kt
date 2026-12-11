package kotlinxmlsigner.verification.transforms

import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureVerifier

private const val NS = "urn:kxs:synthetic"
private const val UNSUPPORTED_EXPRESSION = "unsupported-expression"

internal suspend fun runFilter2(assets: TransformFixtureFiles): List<String> =
    Filter2Cases(assets).run()

private class Filter2Cases(private val assets: TransformFixtureFiles) {
    private val correct = readKey("signer.spki")
    private val wrong = readKey("other.spki")
    private val verifier = XmlSignatureVerifier()
    private val payload =
        XmlPayloadRequirement(
            XmlElementLocation(
                elementPath = listOf(0),
                expectedName = XmlExpandedName(namespaceUri = NS, localName = "payload"),
                expectedParentName = XmlExpandedName(namespaceUri = NS, localName = "bundle"),
            ),
        )
    private val idPolicy =
        XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))

    suspend fun run(): List<String> = buildList {
        checkPayloadCoverage(this)
        checkAuthenticationOrdering(this)
        checkExclusiveAndLegacy(this)
    }

    private suspend fun checkPayloadCoverage(cases: MutableList<String>) {
        val complete = checkNotNull(verify("complete") as? XmlSignatureChecked)
        check(
            complete.signature == XmlSignatureCheckState.VALID &&
                complete.integrity == XmlSignatureCheckState.VALID &&
                complete.coverage.state == XmlPayloadCoverageState.MATCH &&
                complete.payload != null,
        )
        cases.add("PASS independent complete filter admits whole payload")

        val partial = checkNotNull(verify("partial") as? XmlSignatureChecked)
        check(
            partial.signature == XmlSignatureCheckState.VALID &&
                partial.references.single().state == XmlSignatureCheckState.VALID &&
                partial.integrity == XmlSignatureCheckState.VALID &&
                partial.coverage.state == XmlPayloadCoverageState.MISMATCH &&
                partial.payload == null,
        )
        cases.add("PASS valid partial filter does not admit whole payload")
    }

    private suspend fun checkAuthenticationOrdering(cases: MutableList<String>) {
        val wrongKey =
            checkNotNull(
                verify(label = UNSUPPORTED_EXPRESSION, key = wrong) as? XmlSignatureChecked,
            )
        check(
            wrongKey.signature == XmlSignatureCheckState.INVALID &&
                wrongKey.references.single().state == XmlSignatureCheckState.NOT_EVALUATED &&
                wrongKey.references.single().failure == null &&
                wrongKey.payload == null,
        )
        cases.add("PASS invalid SignatureValue stops before expression evaluation")

        val unsupported = checkNotNull(verify(UNSUPPORTED_EXPRESSION) as? XmlSignatureChecked)
        check(
            unsupported.signature == XmlSignatureCheckState.VALID &&
                unsupported.references.single().state == XmlSignatureCheckState.NOT_EVALUATED &&
                unsupported.references.single().failure is XmlSignatureFailure.Reference &&
                unsupported.payload == null,
        )
        cases.add("PASS valid SignatureValue does not authorize an unsupported expression")
    }

    private suspend fun checkExclusiveAndLegacy(cases: MutableList<String>) {
        val exclusive = checkNotNull(verify("exclusive") as? XmlSignatureRejected)
        val reason = checkNotNull(exclusive.failure as? XmlSignatureFailure.Signature)
        check(reason.reason == XmlSignatureRejection.UNSUPPORTED_TRANSFORM)
        cases.add("PASS staged profile rejects exclusive SignedInfo with a filter")

        val legacy = checkNotNull(verify("legacy") as? XmlSignatureChecked)
        check(
            legacy.signature == XmlSignatureCheckState.VALID &&
                legacy.integrity == XmlSignatureCheckState.VALID &&
                legacy.payload != null,
        )
        cases.add("PASS existing canonicalization-only signature still verifies")
    }

    private suspend fun verify(label: String, key: PublicKey = correct) =
        verifier.verify(
            xml = assets.open("filter2/$label.xml").bufferedReader().use { it.readText() },
            key = key,
            requiredPayload = payload,
            idPolicy = idPolicy,
        )

    private fun readKey(name: String): PublicKey {
        val encoded = assets.open("filter2/$name").use { it.readBytes() }
        return KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(encoded))
    }
}
