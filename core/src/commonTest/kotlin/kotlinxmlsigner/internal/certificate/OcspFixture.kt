package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OcspSha256Request
import kotlinxmlsigner.evidence.certificate.OfflineOcspPolicy

internal fun wrapOcsp(basic: ByteArray): ByteArray {
    val value = Asn1Sequence(listOf(pathOid("1.3.6.1.5.5.7.48.1.1"), Asn1.OctetString(basic)))
    val status = Asn1Primitive(Asn1Element.Tag.ENUM, byteArrayOf(0))
    return Asn1Sequence(listOf(status, Asn1.ExplicitlyTagged(0uL) { +value })).derEncoded
}

internal fun ocspNoCheck(
    value: Asn1Element = Asn1Primitive(Asn1Element.Tag.NULL, byteArrayOf()),
    critical: Boolean = false,
) = extension("1.3.6.1.5.5.7.48.1.5", value, critical)

private const val REQUEST_LAYERS = 4

internal class OcspFixture {
    val ca = DirectCrlFixture("OCSP authority")
    val delegate = DirectCrlFixture("Delegate")
    val policy = OfflineOcspPolicy(Instant.parse("2026-05-01T12:00:00Z"), 30.minutes)
    val signing = extension("2.5.29.37", Asn1Sequence(listOf(pathOid("1.3.6.1.5.5.7.3.9"))))
    private val produced = pathTime("20260501120000Z", Asn1Element.Tag.TIME_GENERALIZED)
    private val status = Asn1Primitive(contextTag(0uL, constructed = false), byteArrayOf())
    private val signatureId = Asn1Sequence(listOf(pathOid("1.2.840.113549.1.1.11")))
    private val certId = requestId()

    private fun requestId(): Asn1Element {
        val request =
            OcspSha256Request.encode(
                targetCertificate = ca.target,
                issuerCertificate = ca.issuer,
            ) {}
        var current = Asn1Element.parse(request)
        repeat(REQUEST_LAYERS) { current = current.asSequence().children.single() }
        return current
    }

    fun delegateCertificate(extensions: List<Asn1Element> = listOf(signing, ocspNoCheck())) =
        ca.certificate(
            serial = 2,
            subject = delegate.name,
            publicKey = delegate.spki,
            extensions = extensions,
        )

    fun response(
        signer: DirectCrlFixture = ca,
        id: Asn1Element = Asn1.ExplicitlyTagged(1uL) { +signer.name },
        candidates: List<ByteArray> = emptyList(),
        extra: Asn1Element? = null,
        algorithm: Asn1Element = signatureId,
    ): ByteArray {
        val single = Asn1Sequence(listOf(certId, status, produced))
        val responses = Asn1Sequence(listOf(single))
        val data = Asn1Sequence(listOfNotNull(id, produced, responses, extra))
        val signature = Asn1BitString(signer.sign(data)).encodeToTlv()
        val certs =
            if (candidates.isEmpty()) {
                null
            } else {
                Asn1.ExplicitlyTagged(0uL) {
                    +Asn1Sequence(candidates.map { Asn1Element.parse(it) })
                }
            }
        return wrapOcsp(Asn1Sequence(listOfNotNull(data, algorithm, signature, certs)).derEncoded)
    }
}
