package kotlinxmlsigner.verification.transforms

import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureVerifier

private const val DATA_NS = "urn:kxs:synthetic"

internal suspend fun runHereFilter2(assets: TransformFixtureFiles): List<String> {
    val signer =
        KeyFactory.getInstance("RSA")
            .generatePublic(
                X509EncodedKeySpec(assets.open("here/signer.spki").use { it.readBytes() }),
            )
    val location =
        XmlElementLocation(
            elementPath = listOf(0),
            expectedName = XmlExpandedName(namespaceUri = DATA_NS, localName = "payload"),
            expectedParentName = XmlExpandedName(namespaceUri = DATA_NS, localName = "bundle"),
        )
    val signature =
        XmlSignatureVerifier()
            .verify(
                xml = assets.open("here/here.xml").bufferedReader().use { it.readText() },
                key = signer,
                requiredPayload = XmlPayloadRequirement(location),
            ) as XmlSignatureChecked
    check(
        signature.signature == XmlSignatureCheckState.VALID &&
            signature.references.single().state == XmlSignatureCheckState.VALID &&
            signature.integrity == XmlSignatureCheckState.VALID &&
            signature.coverage.state == XmlPayloadCoverageState.MATCH &&
            signature.payload != null,
    )
    return listOf(
        "PASS here() subtract excludes the containing Signature and admits the protected sibling",
    )
}
