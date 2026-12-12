package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.reference.XmlParsedReference
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Operation-confined descriptors retain original source identities, never a reconstructed tree. */
internal data class SignatureShape(
    val signature: XmlNodeKey,
    val signedInfo: XmlNodeKey,
    val canonicalization: SignatureCanonicalization,
    val method: SignatureMethod,
    val signatureValue: ByteArray,
    val references: List<SignatureReference>,
)

internal data class SignatureReference(
    val element: XmlNodeKey,
    val uri: String,
    val parsed: XmlParsedReference,
    val type: String?,
    val transforms: List<SignatureTransform>,
    val digestValue: ByteArray,
    val digestMethod: ReferenceDigestMethod = ReferenceDigestMethod.SHA256,
)

internal data class SignatureTransform(
    val element: XmlNodeKey,
    val algorithm: String,
    val canonicalization: SignatureCanonicalization? = null,
)
