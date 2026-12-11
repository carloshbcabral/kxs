package kotlinxmlsigner.internal.detached

import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Strict detached descriptors never masquerade as same-document node selections. */
internal data class DetachedSignatureShape(
    val signedInfo: XmlNodeKey,
    val canonicalization: SignatureCanonicalization,
    val method: SignatureMethod,
    val signatureValue: ByteArray,
    val referenceUri: String,
    val digestValue: ByteArray,
)
