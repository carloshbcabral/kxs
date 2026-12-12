package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Set
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

internal fun cmsOid(value: String) = ObjectIdentifier(value).encodeToTlv()

internal fun cmsAttribute(oid: String, value: Asn1Element) =
    Asn1Sequence(listOf(cmsOid(oid), Asn1Set(listOf(value))))

internal data class SignerInput(val sid: Asn1Element, val signature: ByteArray)

/** Synthetic assertion only. No valid certificate or signer is needed at this parsing boundary. */
internal class CmsFixture(
    val digest: TimestampDigestAlgorithm = TimestampDigestAlgorithm.SHA_256,
    val content: ByteArray = "abc".encodeToByteArray(),
) {
    val signature = byteArrayOf(1, 2, 3)
    val hash =
        when (digest) {
            TimestampDigestAlgorithm.SHA_256 ->
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            TimestampDigestAlgorithm.SHA_384 ->
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            TimestampDigestAlgorithm.SHA_512 ->
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        }.hexToByteArray()

    private val algorithm = Asn1Sequence(listOf(cmsOid(digest.oid)))
    private val type = cmsOid(TST_INFO_OID)
    private val id = Asn1Primitive(ResponseDer.context(0uL, isConstructed = false), byteArrayOf(1))
    private val essId =
        Asn1Sequence(
            listOf(Asn1.OctetString(ByteArray(TimestampDigestAlgorithm.SHA_256.digestLength))),
        )
    val ess = Asn1Sequence(listOf(Asn1Sequence(listOf(essId))))
    val attributes =
        listOf(
            cmsAttribute(CONTENT_TYPE_ATTRIBUTE, type),
            cmsAttribute(MESSAGE_DIGEST_ATTRIBUTE, Asn1.OctetString(hash)),
            cmsAttribute(ESS_V2_ATTRIBUTE, ess),
        )
    val certificate = Asn1Sequence(listOf(Asn1.Int(1)))

    fun token(
        signed: List<Asn1Element> = attributes,
        certificates: List<Asn1Element>? = null,
        signerCount: Int = 1,
        signatureAlgorithm: Asn1Element = Asn1Sequence(listOf(cmsOid(RSA_OID))),
        proof: SignerInput = SignerInput(id, signature),
    ): ByteArray {
        val attrs =
            Asn1.ExplicitlyTagged(0uL) {
                for (entry in Asn1Set(signed).children) {
                    +entry
                }
            }
        val signer =
            Asn1Sequence(
                listOf(
                    Asn1.Int(if (proof.sid.tag == Asn1Element.Tag.SEQUENCE) 1 else 3),
                    proof.sid,
                    algorithm,
                    attrs,
                    signatureAlgorithm,
                    Asn1.OctetString(proof.signature),
                ),
            )
        val body =
            Asn1Sequence(listOf(type, Asn1.ExplicitlyTagged(0uL) { +Asn1.OctetString(content) }))
        val candidates = certificates?.let { values ->
            Asn1.ExplicitlyTagged(0uL) {
                for (value in values) {
                    +value
                }
            }
        }
        val fields =
            listOfNotNull(
                Asn1.Int(3),
                Asn1Set(listOf(algorithm)),
                body,
                candidates,
                Asn1Set(List(signerCount) { signer }),
            )
        val envelope = Asn1.ExplicitlyTagged(0uL) { +Asn1Sequence(fields) }
        return Asn1Sequence(listOf(cmsOid(SIGNED_DATA_OID), envelope)).derEncoded
    }
}
