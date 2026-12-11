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
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureVerifier

private const val NAMESPACE = "urn:kxs:synthetic"
private const val SPLIT_CHILDREN = "split-children"

internal suspend fun runBase64(assets: TransformFixtureFiles): List<String> = buildList {
    val probe = Base64Probe(fixtures = assets, key = readKey(assets))
    val verifier = XmlSignatureVerifier()
    probe.checkDecodedReference(verifier = verifier, label = "text-only")
    add("PASS Base64 text-only reference authenticates only decoded bytes")
    probe.checkDecodedReference(verifier = verifier, label = SPLIT_CHILDREN)
    add("PASS Base64 split-children reference authenticates only decoded bytes")
    probe.checkDecodedReferenceLimit()
    add("PASS Base64 decoded-reference budget accepts exact size and rejects one byte less")
}

private class Base64Probe(private val fixtures: TransformFixtureFiles, private val key: PublicKey) {
    private val payload =
        XmlPayloadRequirement(
            XmlElementLocation(
                elementPath = listOf(0),
                expectedName = XmlExpandedName(namespaceUri = NAMESPACE, localName = "Payload"),
                expectedParentName =
                    XmlExpandedName(namespaceUri = NAMESPACE, localName = "Bundle"),
            ),
        )
    private val idPolicy =
        XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))

    suspend fun checkDecodedReference(verifier: XmlSignatureVerifier, label: String) {
        val result = verify(verifier, label)
        val reference = result.references.single()
        check(result.signature == XmlSignatureCheckState.VALID)
        check(result.integrity == XmlSignatureCheckState.VALID)
        check(reference.index == 0 && reference.state == XmlSignatureCheckState.VALID)
        check(reference.canonicalization == null && reference.failure == null)
        check(result.coverage.state == XmlPayloadCoverageState.MISMATCH && result.payload == null)
    }

    suspend fun checkDecodedReferenceLimit() {
        val decodedSize = fixtures.open("base64/decoded.bin").use { it.readBytes().size }
        check(decodedSize > 0)
        val exact =
            XmlSignatureVerifier(
                signatureLimits = XmlSignatureLimits(maxReferenceBytes = decodedSize),
            )
        checkDecodedReference(verifier = exact, label = SPLIT_CHILDREN)

        val below =
            XmlSignatureVerifier(
                signatureLimits = XmlSignatureLimits(maxReferenceBytes = decodedSize - 1),
            )
        val result = verify(verifier = below, label = SPLIT_CHILDREN)
        val reference = result.references.single()
        val failure = reference.failure as? XmlSignatureFailure.Signature
        check(result.signature == XmlSignatureCheckState.VALID)
        check(result.integrity == XmlSignatureCheckState.NOT_EVALUATED)
        check(reference.state == XmlSignatureCheckState.NOT_EVALUATED)
        check(failure?.reason == XmlSignatureRejection.REFERENCE_BYTES_LIMIT)
        check(
            result.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED &&
                result.payload == null,
        )
    }

    private suspend fun verify(verifier: XmlSignatureVerifier, label: String): XmlSignatureChecked {
        val result =
            verifier.verify(
                xml = fixtures.open("base64/$label.xml").bufferedReader().use { it.readText() },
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
}

private fun readKey(assets: TransformFixtureFiles): PublicKey =
    KeyFactory.getInstance("RSA")
        .generatePublic(
            X509EncodedKeySpec(assets.open("base64/signer.spki").use { it.readBytes() }),
        )
