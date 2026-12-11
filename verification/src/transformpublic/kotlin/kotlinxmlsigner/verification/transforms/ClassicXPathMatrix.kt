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
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureVerifier

private const val NS = "urn:kxs:synthetic"

internal suspend fun runClassicXPath(assets: TransformFixtureFiles): List<String> = buildList {
    val key = readKey(assets)
    val verifier = XmlSignatureVerifier()
    val payload =
        XmlPayloadRequirement(
            XmlElementLocation(
                elementPath = listOf(0),
                expectedName = XmlExpandedName(namespaceUri = NS, localName = "Payload"),
                expectedParentName = XmlExpandedName(namespaceUri = NS, localName = "Bundle"),
            ),
        )
    val idPolicy =
        XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))
    suspend fun verify(label: String): XmlSignatureChecked {
        val result =
            verifier.verify(
                xml = assets.open("classic/$label.xml").bufferedReader().use { it.readText() },
                key = key,
                requiredPayload = payload,
                idPolicy = idPolicy,
            )
        if (result is XmlSignatureRejected) {
            error("The $label fixture was rejected in " + result.failure.domain)
        }
        check(result is XmlSignatureChecked)
        return result
    }

    val complete = verify("complete")
    check(
        complete.signature == XmlSignatureCheckState.VALID &&
            complete.references.single().state == XmlSignatureCheckState.VALID &&
            complete.integrity == XmlSignatureCheckState.VALID &&
            complete.coverage.state == XmlPayloadCoverageState.MATCH &&
            complete.payload != null,
    ) {
        "Complete XPath signature, reference, integrity or payload coverage differs."
    }
    add("PASS classic XPath preserves explicit-ID payload coverage")

    val partial = verify("partial")
    check(
        partial.signature == XmlSignatureCheckState.VALID &&
            partial.references.single().state == XmlSignatureCheckState.VALID &&
            partial.integrity == XmlSignatureCheckState.VALID &&
            partial.coverage.state == XmlPayloadCoverageState.MISMATCH &&
            partial.payload == null,
    ) {
        "Partial XPath signature, reference, integrity or payload coverage differs."
    }
    add("PASS classic XPath partial digest does not admit whole payload")

    checkUnsupported(verify("unsupported-expression"))
    add("PASS classic XPath rejects unsupported ordinary predicate")
}

private fun checkUnsupported(unsupported: XmlSignatureChecked) {
    val reference = unsupported.references.single()
    val failure = reference.failure as? XmlSignatureFailure.Reference
    check(
        unsupported.signature == XmlSignatureCheckState.VALID &&
            reference.state == XmlSignatureCheckState.NOT_EVALUATED &&
            failure?.reason == XmlSignatureReferenceRejection.INVALID_TRANSFORM_CONTEXT &&
            unsupported.payload == null,
    ) {
        "Unsupported XPath predicate did not fail closed after SignatureValue validation."
    }
}

private fun readKey(assets: TransformFixtureFiles): PublicKey =
    KeyFactory.getInstance("RSA")
        .generatePublic(
            X509EncodedKeySpec(assets.open("classic/signer.spki").use { it.readBytes() }),
        )
