package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.xml.XmlDocument

/** One root Signature containing the complete logical XML input inside one Object. */
internal class EnvelopingSignatureTree(
    objectId: String,
    signatureMethod: SignatureMethod,
    checkpoint: () -> Unit,
) {
    private val id = objectId
    private val elements =
        CreationSignatureElements(
            signedInfoMethod =
                checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE)),
            referenceUri = "#$objectId",
            signatureMethod = signatureMethod,
            transformUris = listOf(SignatureAlgorithms.EXCLUSIVE),
            checkpoint = checkpoint,
        )

    fun build(source: XmlSnapshot, digest: ByteArray, signature: ByteArray): XmlDocument =
        XmlDocument(
            listOf(
                elements.signature(
                    digest = digest,
                    signature = signature,
                    objects = listOf(elements.xmlObject(source, id)),
                ),
            ),
        )
}
