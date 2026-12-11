package kotlinxmlsigner.qualification.saml

import java.io.File
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureVerification

private const val PROBE_RSA_BITS = 2_048
private val idAttribute = XmlExpandedName(namespaceUri = "", localName = "ID")
private val fixtureNames =
    listOf(
        "metadata-signer.der",
        "signed-aggregate.xml",
        "signed-child.xml",
        "unsigned-entity.xml",
        "response-with-issuer.xml",
        "unsigned-assertion.xml",
    )

/** Replays the fixed SAML cases with a fresh in-memory signing key pair. */
internal object SamlCoverageProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        check(arguments.size == fixtureNames.size)
        val paths = fixtureNames.zip(arguments).toMap()
        val fixtures = SamlFixtures { name -> File(paths.getValue(name)).readBytes() }
        runSamlMatrix(fixtures) { name -> System.out.println(name) }
    }
}

internal suspend fun runSamlMatrix(fixtures: SamlFixtures, report: (String) -> Unit) {
    val rsa =
        KeyPairGenerator.getInstance("RSA").apply { initialize(PROBE_RSA_BITS) }.generateKeyPair()
    val ec =
        KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()
    runGoldenMetadataCases(fixtures, report)
    runAuthoredMetadataCases(fixtures = fixtures, rsa = rsa, ec = ec, report = report)
    runSamlSmokeCases(fixtures = fixtures, rsa = rsa, ec = ec, report = report)
}

internal class SamlFixtures(private val readBytes: (String) -> ByteArray) {
    fun xml(name: String): String = readBytes(name).decodeToString()

    fun certificate(name: String): X509Certificate =
        readBytes(name).inputStream().use { input ->
            val certificate = CertificateFactory.getInstance("X.509").generateCertificate(input)
            check(certificate is X509Certificate)
            certificate
        }
}

internal fun required(
    name: XmlExpandedName,
    path: List<Int> = emptyList(),
    parent: XmlExpandedName? = null,
): XmlPayloadRequirement =
    XmlPayloadRequirement(
        XmlElementLocation(elementPath = path, expectedName = name, expectedParentName = parent),
    )

internal suspend fun verifyExactRoot(
    verification: XmlSignatureVerification,
    payload: XmlProtectedPayload?,
    trustedKeyIndex: Int?,
    root: XmlExpandedName,
    id: String,
): XmlProtectedPayload {
    check(verification is XmlSignatureChecked)
    check(verification.signature == XmlSignatureCheckState.VALID)
    check(verification.integrity == XmlSignatureCheckState.VALID)
    check(payload != null && payload === verification.payload)
    check(trustedKeyIndex == 0 && payload.referenceIndex == 0)
    check(payload.root.name == root && payload.root.observedLocation.elementPath.isEmpty())
    val identifier = payload.root.attributes().single { attribute -> attribute.name == idAttribute }
    check(identifier.canonicalValue == id)
    return payload
}
