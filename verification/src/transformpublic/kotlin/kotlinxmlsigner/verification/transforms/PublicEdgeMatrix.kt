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
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureVerifier

private const val NS = "urn:kxs:synthetic"
private const val PAYLOAD = "Payload"

internal suspend fun runPublicEdge(assets: TransformFixtureFiles): List<String> = buildList {
    val filter2 = Probe(assets, "final-filter2")
    val classic = Probe(assets, "final-classic")
    val base64 = Probe(assets, "final-base64")
    val payload = requirement(path = listOf(0), localName = PAYLOAD, parentName = "Bundle")

    assertValid(filter2.verify("filter2-subtract-union", payload), XmlPayloadCoverageState.MATCH)
    add("PASS filter2-subtract-union whole payload")

    assertValid(filter2.verify("filter2-union-subtract", payload), XmlPayloadCoverageState.MISMATCH)
    val stock = filter2.verify("filter2-union-subtract-stock", payload)
    check(stock.signature == XmlSignatureCheckState.VALID)
    check(stock.references.single().state == XmlSignatureCheckState.INVALID)
    check(stock.integrity == XmlSignatureCheckState.INVALID && stock.payload == null)
    add(
        "PASS filter2-union-subtract partial payload and stock JDK digest divergence",
    )

    assertValid(classic.verify("classic-empty", payload), XmlPayloadCoverageState.MISMATCH)
    add("PASS classic-empty valid empty digest without XML payload")

    val required = requirement(path = listOf(0, 0), localName = "Required", parentName = PAYLOAD)
    val optional = requirement(path = listOf(0, 1), localName = "Optional", parentName = PAYLOAD)
    assertValid(classic.verify("classic-optional", required), XmlPayloadCoverageState.MATCH)
    assertValid(classic.verify("classic-optional", optional), XmlPayloadCoverageState.MISMATCH)
    add(
        "PASS classic-optional authenticates required child and excludes optional child",
    )

    val malformed = base64.verify("base64-malformed", payload)
    val reference = malformed.references.single()
    val failure = reference.failure as? XmlSignatureFailure.Signature
    check(malformed.signature == XmlSignatureCheckState.VALID)
    check(malformed.integrity == XmlSignatureCheckState.NOT_EVALUATED)
    check(reference.state == XmlSignatureCheckState.NOT_EVALUATED)
    check(failure?.reason == XmlSignatureRejection.MALFORMED_VALUE)
    check(
        malformed.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED &&
            malformed.payload == null,
    )
    add("PASS base64-malformed ordinary lexical rejection")
}

private class Probe(private val assets: TransformFixtureFiles, private val folder: String) {
    private val verifier = XmlSignatureVerifier()
    private val key: PublicKey =
        KeyFactory.getInstance("RSA")
            .generatePublic(
                X509EncodedKeySpec(assets.open("$folder/signer.spki").use { it.readBytes() }),
            )
    private val idPolicy =
        XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))

    suspend fun verify(label: String, payload: XmlPayloadRequirement): XmlSignatureChecked {
        val result =
            verifier.verify(
                xml = assets.open("$folder/$label.xml").bufferedReader().use { it.readText() },
                key = key,
                requiredPayload = payload,
                idPolicy = idPolicy,
            )
        check(result is XmlSignatureChecked) { "Unexpected verifier result for $label: $result" }
        return result
    }
}

private fun requirement(
    path: List<Int>,
    localName: String,
    parentName: String,
): XmlPayloadRequirement =
    XmlPayloadRequirement(
        XmlElementLocation(
            elementPath = path,
            expectedName = XmlExpandedName(namespaceUri = NS, localName = localName),
            expectedParentName = XmlExpandedName(namespaceUri = NS, localName = parentName),
        ),
    )

private fun assertValid(result: XmlSignatureChecked, coverage: XmlPayloadCoverageState) {
    check(result.signature == XmlSignatureCheckState.VALID)
    check(result.references.single().state == XmlSignatureCheckState.VALID)
    check(result.integrity == XmlSignatureCheckState.VALID)
    check(result.coverage.state == coverage) {
        "Expected coverage $coverage, got ${result.coverage.state}"
    }
    check((result.payload != null) == (coverage == XmlPayloadCoverageState.MATCH))
}
