package kotlinxmlsigner.qualification.soap.combined

import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSoapSignatureVerifier
import kotlinxmlsigner.XmlSoapTimestampFreshness
import kotlinxmlsigner.XmlSoapTimestampPolicy

private const val ROUTING_NAMESPACE = "urn:kotlinxmlsigner:synthetic:soap-routing"
private const val GATEWAY = "urn:kotlinxmlsigner:synthetic:gateway"

internal object SoapHeadersFreshnessConsumer {
    suspend fun run(assets: MatrixAssets, observe: (String) -> Unit) {
        val keys = KeyFactory.getInstance("RSA")
        val signer = keys.generatePublic(X509EncodedKeySpec(assets.bytes("signer.spki")))
        val unrelated = keys.generatePublic(X509EncodedKeySpec(assets.bytes("unrelated.spki")))
        val names =
            listOf(
                XmlExpandedName(namespaceUri = ROUTING_NAMESPACE, localName = "MessageID"),
                XmlExpandedName(namespaceUri = ROUTING_NAMESPACE, localName = "Action"),
            )
        val policy =
            XmlSoapTimestampPolicy(
                maximumAge = 5.minutes,
                clockSkew = Duration.ZERO,
                isExpirationRequired = true,
            )
        val receiverTime = Instant.parse("2026-11-24T13:01:00Z")
        val verifier = XmlSoapSignatureVerifier()
        for (edition in listOf("soap11", "soap12")) {
            val xml = assets.text("$edition-gateway.xml")
            val checked =
                verifier.verify(
                    xml = xml,
                    key = signer,
                    requiredHeaders = names,
                    expectedTarget = GATEWAY,
                    requiresTimestamp = true,
                )
            val admitted = policy.evaluate(checked, receiverTime)
            check(admitted is XmlSoapTimestampFreshness.Fresh)
            check(admitted.body === checked.body && checked.headers.keys == names.toSet())
            check(admitted.createdAt == Instant.parse("2026-11-24T13:00:00Z"))
            observe("PASS $edition fresh Body and authenticated application headers")

            val expired = policy.evaluate(checked, Instant.parse("2026-11-24T13:05:00Z"))
            check(expired == XmlSoapTimestampFreshness.Rejected.EXPIRED)
            observe("PASS $edition signed expiration governs the checked message")

            val invalid =
                verifier.verify(
                    xml = xml,
                    key = unrelated,
                    requiredHeaders = names,
                    expectedTarget = GATEWAY,
                    requiresTimestamp = true,
                )
            val rejected = policy.evaluate(invalid, receiverTime)
            check(
                rejected == XmlSoapTimestampFreshness.Rejected.BODY_NOT_AUTHENTICATED &&
                    invalid.headers.isEmpty(),
            )
            observe("PASS $edition unauthorized message fails both requirements")
        }
    }
}
