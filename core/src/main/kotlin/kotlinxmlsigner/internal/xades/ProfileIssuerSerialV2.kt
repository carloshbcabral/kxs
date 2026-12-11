package kotlinxmlsigner.internal.xades

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.internal.signature.SigningCertificateIdentity
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.signature.rethrowProviderAbort
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** ETSI EN 319 132-1 §5.2.2 and RFC 5035 §4, ordinary public-key certificates. */
internal object ProfileIssuerSerialV2 {
    private const val MAXIMUM_HINT_BYTES = 4_096
    private const val DIRECTORY_NAME = 4uL
    private val directoryName =
        Asn1Element.Tag(DIRECTORY_NAME, constructed = true, tagClass = TagClass.CONTEXT_SPECIFIC)

    fun check(tree: ProfileSemanticTree, key: XmlNodeKey, certificate: SigningCertificateIdentity) {
        tree.attributes(key, emptySet())
        val encoded = tree.binary(key, MAXIMUM_HINT_BYTES)
        val checkpoint = tree.core.work.checkpoint
        checkpoint()
        val isConsistent =
            try {
                matches(encoded, certificate, checkpoint)
            } catch (failure: Asn1Exception) {
                rethrowProviderAbort(failure)
                invalid()
            } catch (failure: IllegalArgumentException) {
                rethrowProviderAbort(failure)
                invalid()
            }
        checkpoint()
        if (!isConsistent) semanticReject("ISSUER_SERIAL_V2_INCONSISTENT")
    }

    private fun matches(
        encoded: ByteArray,
        certificate: SigningCertificateIdentity,
        checkpoint: () -> Unit,
    ): Boolean {
        val fields = Asn1Element.parse(encoded, limit = encoded.size.toLong()).asSequence().children
        if (fields.size != 2) invalid()
        val tagged = fields.first().asSequence().children.singleOrNull() ?: invalid()
        if (tagged.tag != directoryName) invalid()
        val name = tagged.asStructure().children.singleOrNull() ?: invalid()
        val serial =
            fields.last().asPrimitive().decodeToAsn1Integer(assertTag = Asn1Element.Tag.INT)
        val issuer = certificate.issuerX500Principal.encoded
        val certificateName =
            Asn1Element.parse(issuer, limit = SigningCertificateInput.MAXIMUM_BYTES.toLong())
        val isSameName =
            ProfileIssuerName.matches(
                supplied = name,
                expected = certificateName,
                checkpoint = checkpoint,
            )
        val expected = Asn1Integer.fromTwosComplement(certificate.serialNumber.toByteArray())
        return isSameName && serial == expected
    }

    private fun invalid(): Nothing = semanticReject("ISSUER_SERIAL_V2_INVALID")
}
