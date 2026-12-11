package kotlinxmlsigner

import java.time.Instant
import java.time.format.DateTimeFormatter
import kotlinxmlsigner.internal.mime.BoundedMimeDisposition
import kotlinxmlsigner.internal.mime.BoundedMimeLexical
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

/** Exact identifiers emitted on the generated XAdES Signature and its two References. */
public class XmlXadesSignatureIds(
    /** The generated ds:Signature Id and the structural QualifyingProperties target. */
    public val signature: String,
    /** Id of the generated SignedProperties element. */
    public val signedProperties: String,
    /** Id of the data Reference linked from DataObjectFormat. */
    public val dataReference: String,
    /** Id of the typed SignedProperties Reference. */
    public val propertiesReference: String,
) {
    internal fun ordered(): List<String> =
        listOf(signature, signedProperties, dataReference, propertiesReference)
}

/** Inputs common to the two direct-incorporation XAdES creation operations. */
public class XmlXadesSignatureOptions(
    /** Independently expected location and exact bare-ID URI of one non-root XML subtree. */
    public val payload: XmlSameDocumentReferenceTarget,
    /** Distinct XML NCNames for generated elements in the same document. */
    public val ids: XmlXadesSignatureIds,
    /** Signer-claimed creation time, rendered in UTC. */
    public val signingTime: Instant,
    /** Media type of the signed data, in the supported bounded MIME lexical form. */
    public val mimeType: String,
    /** Method for SignedInfo; Reference and certificate digests use SHA-256. */
    public val signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
) {
    internal fun checkedSigningTime(): String {
        if (signingTime < MINIMUM_TIME || signingTime > MAXIMUM_TIME) {
            rejectSignature(SignatureRejection.MALFORMED_VALUE)
        }
        return DateTimeFormatter.ISO_INSTANT.format(signingTime)
    }

    internal fun requireSupportedMimeType() {
        if (
            BoundedMimeLexical.classify(mimeType) !=
                BoundedMimeDisposition.SUPPORTED_LEXICAL_MINIMUM
        ) {
            rejectSignature(SignatureRejection.MALFORMED_VALUE)
        }
    }

    private companion object {
        val MINIMUM_TIME: Instant = Instant.parse("0001-01-01T00:00:00Z")
        val MAXIMUM_TIME: Instant = Instant.parse("9999-12-31T23:59:59.999999999Z")
    }
}
